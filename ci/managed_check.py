"""One real server at a time. No registry, host ports, helper images or external routes."""
from pathlib import Path
import hashlib
import json
import os
import re
import secrets
import subprocess
import tempfile
import sys

from container import Stack, SOURCE, PROJECT, IMAGE, bridge, docker, sudo, eventually
from managed_fixture import invoke as acl_fixture
from managed_health import live_probe

SIM = os.environ.get("SIMULATED_UG_IMAGE")


class ManagedStack(Stack):
    def dc(self,*cmd,**kwargs):
        return docker("compose","-p",PROJECT,"-f",self.file,"-f",SOURCE/"ci/managed-single.yaml",*cmd,**kwargs)


def bind_cases(tmp, gateway, ca, mode):
    base = tmp / ("ll-acl-" + mode)
    base.mkdir()
    s = ManagedStack.__new__(ManagedStack)
    s.tmp,s.gateway,s.root,s.file=base,gateway,ca,base/"new.yaml"
    s.password,s.fp=secrets.token_urlsafe(28),""
    (tmp/"mode").write_text("normal")
    image = SIM if mode=="projected" else IMAGE
    enroll=True
    def configure():
        text=(SOURCE/("compose.managed-new.yaml" if enroll else "compose.managed.yaml")).read_text()
        command="start-nas-managed-new" if enroll else "start-nas-managed"
        s.file.write_text(text)
        config = json.loads(docker("compose", "-p", PROJECT, "-f", s.file, "config", "--format", "json"))
        spec = config["services"]["layolink"]
        assert spec["logging"]["options"] == {"max-size": "2m", "max-file": "2"}
        assert "driver" not in spec["logging"] and not config.get("volumes")
        assert {p["target"] for p in spec["ports"]} == {18444, 8443, 8445}
        assert all(x["pull_policy"] == "always" for x in config["services"].values())
        assert set(config["services"])=={"layolink"} and not spec.get("depends_on")
        assert spec["command"]==[command] and spec["restart"]=="no"
        assert spec["healthcheck"]["test"]==["CMD","/layolink","probe-nas-managed"]
        assert spec["environment"]["ADMIN_IP"]=="192.168.1.20"
        assert all(v["type"]=="bind" and not v.get("bind",{}).get("create_host_path") for v in spec["volumes"])
        assert len(spec["volumes"])==4
        assert spec["image"]=="ghcr.io/chengslog/layolink-server:latest" and spec["platform"]=="linux/amd64"
        assert spec["read_only"] and spec["user"]=="0:0" and spec["cap_drop"]==["ALL"]
        assert set(spec["cap_add"])=={"CHOWN","SETUID","SETGID","SETPCAP"}
        assert spec["security_opt"]==["no-new-privileges:true"] and "privileged" not in spec
        assert spec["pids_limit"]==128 and spec["mem_limit"] in ("1610612736",1610612736)
        assert spec["stop_grace_period"]=="35s"
        assert spec["environment"]=={"ADMIN_IP":"192.168.1.20","HTTPS_PORT":"18443","WEBDAV_PORT":"18445","WEBDAV_NAS_PORT":"5006"}
        assert {(x["host_ip"],str(x["published"]),x["target"],x["protocol"]) for x in spec["ports"]}=={("192.168.1.20","18444",18444,"tcp"),("::","18443",8443,"tcp"),("::","18445",8445,"tcp")}
        assert spec["tmpfs"]==["/tmp:mode=1777,noexec,nosuid,nodev,size=64m"]
        s.file.write_text(text.replace("ghcr.io/chengslog/layolink-server:latest", image)
                          .replace("pull_policy: always", "pull_policy: never"))

    configure()
    data, private = base / "data", base / "private"
    vault = private / "layolink"
    for folder in [base / "Apps", base / "backups"]:
        folder.mkdir()
        (folder / "existing").write_text("kept")
    apps,backups=base/"Apps",base/"backups"
    (apps/"fixture.crt").write_bytes(ca.read_bytes())
    sudo("chown","1000:1000",apps,backups)
    sudo("chmod","0555",apps,backups)

    def runtime_identity(pid):
        tasks = sudo("ls", f"/proc/{pid}/task").split()
        assert tasks
        for tid in tasks:
            status = sudo("cat", f"/proc/{pid}/task/{tid}/status")
            fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
            assert all(fields[k].split() == ["1000"] * 4 for k in ("Uid", "Gid"))
            assert not fields["Groups"].split() and fields["NoNewPrivs"].strip() == "1"
            assert all(int(fields[k], 16) == 0 for k in ("CapEff", "CapPrm", "CapBnd", "CapAmb", "CapInh"))

    def graceful():
        s.dc("stop", "layolink")
        state = json.loads(docker("inspect", s.id))[0]["State"]
        assert state["Status"] == "exited" and state["ExitCode"] == 0 and not state["OOMKilled"]

    def start(fresh=False, restart=False):
        s.cookie = s.csrf = ""
        if restart:
            graceful()
            docker("start", s.id)
        else:
            s.dc("up", "-d", "--no-build", "--pull", "never", "--force-recreate")
        s.id = s.dc("ps", "-aq", "layolink")
        detail = json.loads(docker("inspect", s.id))[0]
        assert detail["Image"] == docker("image", "inspect", "--format", "{{.Id}}", image)
        assert detail["HostConfig"]["ReadonlyRootfs"]
        assert s.dc("ps", "-aq").splitlines()==[s.id]
        assert detail["Config"]["User"]=="0:0" and not detail["HostConfig"]["Privileged"]
        assert {c.removeprefix("CAP_") for c in detail["HostConfig"]["CapAdd"]}=={"CHOWN","SETGID","SETUID","SETPCAP"}
        binds = {m["Destination"]: m["Source"] for m in detail["Mounts"] if m["Type"] == "bind"}
        for name in ("data", "private", "Apps", "backups"):
            assert binds["/" + name.lower()] == str(base / name)
        assert len(detail["Mounts"])==len(binds)==4
        assert not detail["HostConfig"]["PortBindings"] and detail["HostConfig"]["RestartPolicy"]["Name"]=="no"
        interface,=detail["NetworkSettings"]["Networks"].values()
        s.ip,s.ip6=interface["IPAddress"],interface["GlobalIPv6Address"]
        def ready():
            logs = s.logs()
            reason = re.search(r"^STORAGE ([A-Z0-9_]+)$", logs, re.M)
            if reason:
                raise AssertionError((mode, reason.group(1)))
            return re.search(r"SHA-256 ([0-9A-F]{64})", logs)
        fp = eventually(ready, 20).group(1)
        assert not s.fp or fp == s.fp
        s.fp = fp
        eventually(lambda: docker("inspect","--format","{{.State.Health.Status}}",s.id)=="healthy")
        runtime_identity(detail["State"]["Pid"])
        docker("exec",s.id,"/layolink","probe-nas-managed")
        session=s.admin("session",method="GET")
        assert session["release"]==os.environ["RELEASE_VERSION"]
        assert session["claimed"] == (not fresh)
        s.admin("status", expected=401)
        if not fresh:
            assert "一次性认领码" not in s.logs()

    def login(password):
        s.cookie = s.csrf = ""
        s.csrf = s.admin("login", {"password": password})["csrf"]
        assert "persistent-device" in {d["id"] for d in s.admin("status")["devices"]}

    def guard(reason=None):
        result = subprocess.run(["docker", "compose", "-p", PROJECT, "-f", s.file, "-f", SOURCE / "ci/managed-single.yaml", "run",
                                 "--rm", "--no-deps", "layolink"],
                                capture_output=True, timeout=40)
        out = result.stdout + result.stderr
        assert result.returncode == 1 and "启动失败".encode() in out
        assert "认领码".encode() not in out and b"SHA-256" not in out
        if reason:
            assert ("STORAGE " + reason).encode() in out, reason

    def probe_guard(reason):
        res = subprocess.run(["docker", "compose", "-p", PROJECT, "-f", s.file, "-f", SOURCE / "ci/managed-single.yaml",
                              "run", "--rm", "--no-deps", "layolink", "probe-nas-managed"],
                             capture_output=True, timeout=30, text=True)
        codes = re.findall(r"^STORAGE ([A-Z0-9_]+)$", res.stderr + res.stdout, re.M)
        assert res.returncode == 1 and codes == [reason], (reason,codes)

    try:
        sudo("install", "-d", "-m", "0755", data, private)
        acl_fixture(base,mode)
        if mode=="projected":
            print("SIMULATED kernel-only views on fresh bind roots: both archive keys and two arbitrary user markers, no POSIX ACL, unsupported self and merged, startup hypothetical projection, service pseudo denied",flush=True)
        else:
            print("NATIVE unmodified binary: arbitrary user markers on both empty roots, no POSIX ACL",flush=True)
        parent_state=acl_fixture(base,"snapshot")
        # Explicit create_host_path=false must also be honored by the live CLI.
        # Only change the test template to reference a nonexistent source.
        text=s.file.read_text()
        for source in ("data","private","Apps","backups"):
            missing = base/("missing-"+source)
            s.file.write_text(text.replace("source: ./"+source+"\n","source: ./"+missing.name+"\n"))
            result=subprocess.run(["docker","compose","-p",PROJECT,"-f",s.file,"-f",SOURCE/"ci/managed-single.yaml",
                                   "create","--no-build","--pull","never"],capture_output=True,timeout=30)
            assert result.returncode!=0 and not missing.exists() and missing.name.encode() in result.stderr
            s.dc("down")
        s.file.write_text(text)
        print("PASS all missing bind sources rejected without creation",mode,flush=True)
        enroll=False
        configure()
        guard("NAS_EXPECT_EXISTING")
        enroll=True
        configure()
        assert not list(data.iterdir()) and not list(private.iterdir())
        assert parent_state==acl_fixture(base,"snapshot")
        print("PASS reopen refuses a missing pair even when both mount roots are empty",mode,flush=True)
        data,private=data/".layolink-store",private/".layolink-store"
        vault=private/"layolink"
        start(True)
        acl_fixture(base,"outsider")
        assert parent_state==acl_fixture(base,"snapshot")
        print("PASS actual service identity create/read/write/exclusive rename/unlink/fsync; outsider cannot enter or replace; parents unchanged",mode,flush=True)
        for folder in (data, private, vault):
            assert sudo("stat", "-c", "%u:%g:%a", folder) == "1000:1000:700"
        # Claim on the enrollment command before switching to the reopen-only file.
        code = re.search(r"一次性认领码 ([0-9A-F]{24})", s.logs()).group(1)
        claim = s.admin("claim", {"code": code, "password": s.password})
        s.csrf = claim["csrf"]
        phone=s.admin("register", {"id": "persistent-device", "role": "editor"})["token"]
        token=s.admin("register", {"id": "fixture-writer", "role": "writer"})["token"]
        cfg={"domain":"sync.example.test","zone":"example.test","wait":30,"access":"fake-id-12345","secret":"dummy-password-3456","accepted":True}
        s.admin("configure",cfg)
        def signed():
            status=s.admin("status")["certificate"]
            return not status["busy"] and status["stage"]=="证书已加载"
        eventually(signed,90)
        def serial():
            with s.connect() as sock:
                return hashlib.sha256(sock.getpeercert(True)).digest()
        cert=serial()
        epoch=s.rpc("init",token)["epoch"]
        packet={"format":1,"direction":"chaoxi-desktop-v1","transfer":"initial","profile":"compat","companyOrder":["s"],
                "snapshot":{"schema":1,"complete":True,"source":"siyuan-export-v1","zone":"Asia/Shanghai","day":"2026-12-23","seq":1,
                "feeds":{"market":{},"rates":{"CNY":1}},"things":{"tasks":[{"id":"t","order":0,"title":"synthetic","status":"todo"}],"projects":[],"areas":[],"tags":[]},
                "journal":{"stocks":[{"id":"s","name":"demo","market":"A","code":"01000","currency":"CNY","status":"holding"}],"entries":[],"plans":[],"articles":[]}}}
        assert s.rpc("push",token,{"id":"initial","seed":packet,"n":1,"epoch":epoch,"after":0})["rev"]==1
        saved=s.rpc("init",phone)["view"]["packet"]
        assert saved["snapshot"]["things"]["tasks"][0]["title"]=="synthetic"
        print("PASS initial claim, two devices, actual HTTPS snapshot push/read via mock DNS and CA")
        plan={"operation":"save","revision":0,"at":"03:00","keep":2,"pass":secrets.token_urlsafe(28)}
        assert s.admin("schedule",plan,expected=422)["error"]=="schedule_write"
        s.app_release(phone,denied=True)
        assert docker("inspect","--format","{{.State.Health.Status}}",s.id)=="healthy"
        assert all(sudo("stat","-c","%a",p)=="555" for p in (apps,backups))
        print("PASS health remains green despite both unwritable functions")
        sudo("chmod","0755",apps,backups)
        latest,ipa=s.app_release(phone)
        s.admin("schedule",plan)
        def completed():
            sc=s.admin("status")["schedule"]
            return not sc["running"] and not sc["queued"] and not sc["issue"] and sc.get("file")
        name=eventually(completed)
        backup=backups/name
        assert sudo("head","-c","21",backup)=="age-encryption.org/v1"
        assert sudo("stat","-c","%u:%g:%a",backup)=="1000:1000:600"
        fingerprint=sudo("sha256sum",backup)
        def decrypt_backup():
            cipher=subprocess.check_output(["sudo","-n","cat",backup],stderr=subprocess.PIPE)
            packet=plan["pass"].encode()+b"\n"+cipher
            check=subprocess.run([os.environ["GO_SERVER"],"-test.run=^TestManagedBackupReader$","-test.timeout=2m"],
                                 env=dict(os.environ,LAYOLINK_MANAGED_TEST_SNAPSHOT="yes"),
                                 input=packet,capture_output=True,timeout=130)
            assert check.returncode==0 and b"PASS" in check.stdout and b"no tests to run" not in check.stderr
            print("PASS decrypt isolated age archive, SQLite integrity, both device rows and events",mode,flush=True)
        decrypt_backup()
        def retained():
            assert serial()==cert
            status=s.admin("status")
            assert {d["id"] for d in status["devices"]}=={"fixture-writer","persistent-device"}
            assert s.rpc("init",phone)["view"]["packet"]==saved and s.rpc("init",token)["epoch"]==epoch
            assert status["schedule"]["enabled"] and status["schedule"]["file"]==name
            assert sudo("sha256sum",backup)==fingerprint
            assert s.send("/api/apps/layolink/latest","GET",{},200,token=phone)==latest
            print("PASS retained data, device tokens, certificate, Apps and encrypted backup")
        login(s.password)
        protected = [vault / name for name in ("master", "console", "volumes")]
        def digest(paths):
            return sudo("sha256sum", *paths)
        def device_digest():
            return sudo("python3", "-I", "-c", """
import hashlib, pathlib, sqlite3, sys
db = sqlite3.connect(pathlib.Path(sys.argv[1]).as_uri() + '?immutable=1', uri=True)
row, = db.execute("SELECT id,token,role FROM devices WHERE id='persistent-device'").fetchall()
assert row[0] == 'persistent-device' and row[1] and row[2] == 'editor'
print(hashlib.sha256(repr(row).encode()).hexdigest())
""", data / "sync.db")
        keys = digest(protected)
        before = digest([vault / "admin"])
        graceful()
        s.dc("down")
        device = device_digest()
        enroll=True
        configure()
        guard("NAS_EXPECT_EMPTY")
        assert before==digest([vault/"admin"]) and keys==digest(protected)
        enroll=False
        configure()
        start()
        assert before == digest([vault / "admin"])
        new = secrets.token_urlsafe(27)
        s.cookie = s.csrf = ""
        s.admin("login", {"password": new}, expected=401)
        login(s.password)
        print("PASS first claimed recreation: independent prospective password rejected and original login accepted", mode, flush=True)
        retained()
        s.verify_app(phone, latest, ipa, rotate=False)
        start(restart=True)
        login(s.password)
        print("PASS", mode, "single PID 1, all threads 1000:1000, no groups/caps, Docker health and graceful restart")
        s.cookie = s.csrf = ""
        s.admin("reset", {"code": claim["recovery"], "password": new})
        after_reset = digest([vault / "admin"])
        assert after_reset != before
        s.dc("down")
        start()
        s.admin("login", {"password": s.password}, expected=401)
        login(new)
        assert digest([vault / "admin"]) == after_reset
        print("PASS second claimed recreation: independent original password rejected and recovery password accepted", mode, flush=True)
        retained()
        s.verify_app(phone,latest,ipa)
        decrypt_backup()
        live_probe(s, data, private, mode)
        s.ensure_safe_logs(new,token,phone,plan["pass"])
        s.dc("down")
        assert device == device_digest()
        assert keys == digest(protected)
        assert sudo("stat","-c","%u:%g:%a",vault/"master")=="1000:1000:600"
        for folder in [base / "Apps", base / "backups"]:
            assert (folder / "existing").read_text() == "kept"
        admin = vault / "admin"
        db = data / "sync.db"
        prior = digest([admin, db])
        for target in (admin, db, vault / "master", vault / "volumes", data / ".layolink-volume"):
            sudo("mv", target, base / "held")
            guard()
            probe_guard("PAIR_LIVE")
            assert sudo("test", "!", "-e", target) == ""
            sudo("mv", base / "held", target)
        print("PASS missing admin, DB, master or either binding: reopen and explicit probe refused without recreation",mode,flush=True)
        # Replace only the DB by an independently paired, valid-looking
        # SQLite copy. The original two markers and vault remain unchanged.
        held=base / "saved-original"
        sudo("mv",db,held)
        try:
            sudo("cp","--preserve=all",held,db)
            sudo("python3","-I","-c","import sqlite3,sys; db=sqlite3.connect(sys.argv[1]); db.execute('UPDATE layolink_storage SET binding=lower(hex(randomblob(32)))'); db.commit(); db.close()",db)
            substitute=digest([db])
            guard("PAIR_DB")
            assert substitute==digest([db]) and keys==digest(protected)
        finally:
            sudo("mv",db,base/"decoy")
            sudo("mv",held,db)
        assert prior==digest([admin,db])
        print("PASS same-schema database from a different binding rejected, no reinitialization",mode,flush=True)
        marker = sudo("find", private, "-maxdepth", "1", "-name", ".layolink-new-*")
        wrong = private / (".layolink-new-" + secrets.token_hex(16))
        sudo("mv", marker, wrong)
        guard("PAIR_MISMATCH")
        probe_guard("PAIR_MISMATCH")
        sudo("mv", wrong, marker)
        sudo("chmod", "0755", private)
        guard()
        sudo("chmod", "0700", private)
        assert keys == digest(protected) and prior == digest([admin, db])
        sudo("mv", private, base / "held")
        guard("PAIR_PARTIAL")
        sudo("mv", base / "held", private)
        sudo("ln","-s","/apps/fixture.crt",vault/"unexpected")
        guard("B_TREE")
        sudo("unlink",vault/"unexpected")
        assert parent_state == acl_fixture(base, "snapshot")
        assert keys == digest(protected) and prior == digest([admin, db])
        print("PASS", mode, "bind Compose first claim, independent login after rebuild, recovery reset, "
              "new login after rebuild, device and keys retained, missing/mixed/unsafe pair rejected", flush=True)
    finally:
        s.dc("down")
        sudo("chown", "-R", f"{os.getuid()}:{os.getgid()}", base)


def refusals(tmp):
    for scenario,expected in [
        ("strict-opaque","A_ATTR_UNKNOWN"), ("strict-projected","A_ATTR_UNKNOWN"),
        ("foreign-acl","B_ATTR_UNKNOWN"),
        ("unsafe","B_ACL_DEFAULT"), ("blocked","B_TRAVERSE"), ("writable","A_ROOT_MODE"),
        ("partial","PAIR_PARTIAL"), ("child-foreign","B_ATTR_UNKNOWN"), ("unmarked","A_TAG"),
        ("unexpected-inner","B_CHILD"), ("ug-hidden","B_UG_SELF"),
        ("ug-parent","B_UG_MERGED"), ("ug-delete","B_UG_MERGED"), ("ug-acl","B_UG_MERGED"),
        ("ug-default","B_UG_PSEUDO"), ("ug-version","B_UG_SELF"), ("ug-direct","B_UG_SELF"),
        ("flag-denied","B_UG_FLAGS"), ("projected-bad-default","B_ACL_DEFAULT"),
    ]:
        simulated=scenario.startswith("ug-") or scenario in ("strict-projected","flag-denied","projected-bad-default")
        if simulated and not SIM:
            continue
        base=tmp/("ll-acl-deny-"+scenario)
        base.mkdir()
        locations=[base/x for x in ("data","private","Apps","backups")]
        sudo("install","-d","-m","0755",*locations)
        acl_fixture(base,scenario)
        before=acl_fixture(base,"tree")
        image=SIM if simulated else IMAGE
        command="start-nas-managed-new"
        if scenario in ("child-foreign","unmarked","unexpected-inner","ug-hidden"): command="start-nas-managed"
        if scenario.startswith("strict-"): command="start-storage" # explicit environment must not opt in
        mounts=[]
        for folder in locations:
            mounts.extend(["--mount",f"type=bind,src={folder},dst=/{folder.name.lower()}"])
        result=subprocess.run(["docker","run","--rm","--network=none","--pull=never","--read-only","--no-healthcheck",
            "--user=0:0","--cap-drop=ALL","--security-opt=no-new-privileges:true",
            "--cap-add=CHOWN","--cap-add=SETGID","--cap-add=SETUID","--cap-add=SETPCAP",
            *mounts,"-e","ADMIN_IP=192.168.1.20","-e","NAS_MANAGED=true","-e","LAYOLINK_STORAGE_MODE=nas-managed",
            image,command],capture_output=True,text=True,timeout=20)
        output=result.stdout+result.stderr
        codes=re.findall(r"^STORAGE ([A-Z0-9_]+)$",output,re.M)
        assert result.returncode==1 and codes==[expected],(scenario,expected,codes,result.returncode)
        assert before==acl_fixture(base,"tree")
        assert all(value not in output for value in ("not-exported","user.lab","认领码","SHA-256",str(base)))
        print("PASS refusal no fixture mutation or raw metadata",scenario,expected,flush=True)
        sudo("chown","-R",f"{os.getuid()}:{os.getgid()}",base)


if __name__=="__main__":
    assert os.environ.get("GITHUB_ACTIONS")=="true" and os.uname().machine=="x86_64"
    assert not os.environ.get("GH_TOKEN") and not os.environ.get("DOCKER_CONFIG")
    if sys.argv[1:] == ["--native"]:
        SIM=None
    else:
        assert len(sys.argv)==1 and SIM
    with tempfile.TemporaryDirectory() as tmp:
        base=Path(tmp)
        control=base/"ll-acl-dac-control"
        control.mkdir(mode=0o755)
        sudo("install","-d","-m","0755",control/"data",control/"private")
        acl_fixture(control,"dac-control")
        sudo("chown","-R",f"{os.getuid()}:{os.getgid()}",control)
        print("PASS Linux DAC control: owner-added synthetic user and user-ACL-like names, absent and two payloads; service and outsider results unchanged; no UGOS/SMB claim")
        refusals(base)
        for mode in (("projected","native") if SIM else ("native",)):
            isolated=base/mode
            isolated.mkdir()
            with bridge(isolated,managed=True) as (gw,ca):
                bind_cases(isolated,gw,ca,mode)
            print("PASS isolated CA and DNS counters, independent account",mode,flush=True)
