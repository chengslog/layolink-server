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
from managed_legacy import PREVIOUS, verify_previous, original_failure, admin_upload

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
    instrumented=mode in ("projected","delegated")
    image = SIM if instrumented else IMAGE
    if mode=="upgrade":
        verify_previous()
        image=PREVIOUS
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
        assert all(v["type"]=="bind" and bool(v.get("bind",{}).get("create_host_path"))==enroll for v in spec["volumes"])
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
    apps,backups=base/"Apps",base/"backups"
    sources=(data,private,apps,backups)
    assert not any(p.exists() for p in sources)
    # Engines may defer short-bind creation until container *start*. Use
    # the same image's read-only probe first: it must reject the empty
    # pair and leave the four Docker-created roots empty for our fixtures.
    text=s.file.read_text()
    assert text.count('command: ["start-nas-managed-new"]')==1
    s.file.write_text(text.replace('command: ["start-nas-managed-new"]','command: ["probe-nas-managed"]'))
    try:
        s.dc("up","-d","--no-build","--pull","never")
        s.id=s.dc("ps","-aq","layolink")
        eventually(lambda: docker("inspect","--format","{{.State.Status}}",s.id)=="exited",15)
        assert docker("inspect","--format","{{.State.ExitCode}}",s.id)=="1"
        assert re.findall(r"^STORAGE ([A-Z0-9_]+)$",s.logs(),re.M)==["NAS_EXPECT_EXISTING"]
        assert all(p.is_dir() and sudo("stat","-c","%u:%g:%a",p)=="0:0:755" and not list(p.iterdir()) for p in sources)
    finally:
        s.dc("down")
        s.file.write_text(text)
    print("PASS Docker Compose created four missing short binds as empty root-owned 0755 directories",mode,flush=True)
    # No fixture files or manual ownership changes before service start.
    # Capture optional metadata outside the container for preservation checks.
    acl_fixture(base,"outputs-"+mode)
    outputs_before=acl_fixture(base,"output-snapshot")

    def read_counts(output, labels):
        if instrumented:
            counts={name:output.count("LAB_CALL "+name+" ") for name in labels}
            assert all(counts.values()) and "LAB_FORBIDDEN" not in output, counts
            if mode=="delegated" and "SAVE" not in labels:
                assert " ACCESS" in output
            print("PASS managed direct xattr calls",mode,counts,"inheritance/default/archive calls=0",flush=True)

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
        probe=docker("exec",s.id,"/layolink","probe-nas-managed")
        read_counts(probe,["PROBE","CHECK"])
        read_counts(s.logs(),["START","PREVIEW","NEW","SERVICE"] if fresh else ["START","REOPEN","SERVICE"])
        session=s.admin("session",method="GET")
        assert session["release"]==("v1.3.23" if image==PREVIOUS else os.environ["RELEASE_VERSION"])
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
        acl_fixture(base,"plain" if mode=="upgrade" else mode)
        if mode=="upgrade":
            print("UPGRADE existing claimed v1.3.23 to new managed long-bind template",flush=True)
        elif mode=="delegated":
            print("SIMULATED boundary counters on real Linux POSIX default and direct ACLs, masked child grants",flush=True)
        elif mode=="projected":
            print("SIMULATED fresh UG transport: archive widths 4 and 8, opaque user keys, direct view unsupported, hostile propagation payloads, no POSIX ACL, forbidden-call tripwire",flush=True)
        else:
            print("NATIVE unmodified binary: opaque user keys and permissive real POSIX default ACL on both empty roots",flush=True)
        parent_state=acl_fixture(base,"snapshot")
        # Explicit create_host_path=false must also be honored by the live CLI.
        # Only change the test template to reference a nonexistent source.
        enroll=False
        configure()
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
        save_before=s.logs().count("LAB_CALL SAVE ")
        claim = s.admin("claim", {"code": code, "password": s.password})
        if instrumented:
            eventually(lambda: s.logs().count("LAB_CALL SAVE ") > save_before, 5)
            read_counts(s.logs(),["SAVE"])
        s.csrf = claim["csrf"]
        phone=s.admin("register", {"id": "persistent-device", "role": "editor"})["token"]
        token=s.admin("register", {"id": "fixture-writer", "role": "writer"})["token"]
        if mode=="upgrade":
            original_failure(s,apps,backups)
            graceful()
            s.dc("down")
            stable=[vault/n for n in ("admin","master","console","console.crt","volumes")]+[data/".layolink-volume"]
            initial=sudo("sha256sum",*stable)
            enroll=False
            image=IMAGE
            configure()
            def still_original():
                assert all(sudo("stat","-c","%u:%g:%a",p)=="0:0:755" and not list(p.iterdir()) for p in (apps,backups))
                assert initial==sudo("sha256sum",*stable)
            # Valid pair, no running endpoint: the candidate health command
            # must not prepare any optional directory.
            check=subprocess.run(["docker","compose","-p",PROJECT,"-f",s.file,"-f",SOURCE/"ci/managed-single.yaml",
                                  "run","--rm","--no-deps","layolink","probe-nas-managed"],
                                  timeout=25,capture_output=True)
            assert check.returncode==1 and b"AUX " not in check.stdout+check.stderr
            still_original()
            # Mismatched *database* with valid marker names must not be
            # enough to authorize a metadata change on either output.
            original_db=data/"sync.db"
            saved_db=base/"old-db"
            sudo("mv",original_db,saved_db)
            try:
                sudo("cp","--preserve=all",saved_db,original_db)
                sudo("python3","-I","-c","import sqlite3,sys; db=sqlite3.connect(sys.argv[1]); db.execute('UPDATE layolink_storage SET binding=lower(hex(randomblob(32)))'); db.commit(); db.close()",original_db)
                guard("PAIR_DB")
                still_original()
            finally:
                sudo("mv",original_db,base/"unrelated-db")
                sudo("mv",saved_db,original_db)
            mark=sudo("find",private,"-maxdepth","1","-name",".layolink-new-*")
            wrong=private/(".layolink-new-"+secrets.token_hex(16))
            sudo("mv",mark,wrong)
            try:
                guard("PAIR_MISMATCH")
                still_original()
            finally:
                sudo("mv",wrong,mark)
            print("PASS valid-pair health, wrong DB and mismatched-pair reopen never changed the two optional roots",flush=True)
            start()
            login(s.password)
            assert initial==sudo("sha256sum",*stable)
            print("PASS v1.3.23 claimed upgrade on same four paths; original login, admin, both bindings, console, cert and master identical",flush=True)
        assert all(sudo("stat","-c","%u:%g:%a",p)=="1000:0:755" and not list(p.iterdir()) for p in (apps,backups))
        assert all("AUX "+k+" OWNER_READY" in s.logs() for k in ("APPS","BACKUPS"))
        assert outputs_before==acl_fixture(base,"output-snapshot")
        read_counts(s.logs(),["PAIR","OUTPUT"])
        print("PASS automatic empty-output ownership, retained group, mode, inode and xattrs, no manual chown",mode,flush=True)
        # A test trust anchor is needed only after the permission check.
        sudo("install","-m","0644",ca,apps/"fixture.crt")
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
        if mode in ("upgrade","native"):
            release,ipa=admin_upload(s,201)
            latest=s.send("/api/apps/layolink/latest","GET",{},200,token=phone)
            assert latest["build"]==1 and latest["notes"]=="17"
            assert latest["downloadURL"].endswith(release["downloadURL"])
            assert sudo("cat",apps/Path(release["downloadURL"]).parent/"notes.txt")=="17"
            assert len(s.admin("status")["apps"]["versions"])==1
            s.verify_app(phone,latest,ipa,rotate=False)
            print("PASS authenticated console upload 201, numeric notes, exact HTTPS archive and feed",mode,flush=True)
        else:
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
        save_before=s.logs().count("LAB_CALL SAVE ")
        s.admin("reset", {"code": claim["recovery"], "password": new})
        if instrumented:
            eventually(lambda: s.logs().count("LAB_CALL SAVE ") > save_before, 5)
            read_counts(s.logs(),["SAVE"])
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
        assert outputs_before==acl_fixture(base,"output-snapshot")
        assert all(sudo("stat","-c","%u:%g:%a",p)=="1000:0:755" for p in (apps,backups))
        assert (apps/"fixture.crt").read_bytes()==ca.read_bytes()
        admin = vault / "admin"
        db = data / "sync.db"
        prior = digest([admin, db])
        sudo("chmod","0644",vault/"master")
        try:
            guard()
            probe_guard("PAIR_LIVE")
            assert keys==digest(protected) and prior==digest([admin,db])
            assert sudo("stat","-c","%a",vault/"master")=="644"
            print("PASS unsafe master refused by both reopen and probe, retained without repair",mode,flush=True)
        finally:
            sudo("chmod","0600",vault/"master")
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
        ("strict-default","A_ACL_DEFAULT"), ("foreign-acl","B_OUT_ATTR_UNKNOWN"),
        ("blocked","B_OUT_TRAVERSE"), ("writable","A_ROOT_MODE"),
        ("partial","NAS_EMPTY_A_ONLY"), ("child-foreign","B_IN_ATTR_UNKNOWN"), ("unmarked","A_TAG"),
        ("residue-a","NAS_EMPTY_A_ONLY"), ("residue-b","NAS_EMPTY_B_ONLY"),
        ("residue-both","NAS_EMPTY_BOTH"), ("residue-content","PAIR_PARTIAL"),
        ("unexpected-inner","B_CHILD"), ("ug-hidden","B_IN_UG_SELF_GRANT"),
        ("ug-parent","B_OUT_UG_SELF_GRANT"), ("ug-delete","B_OUT_UG_SELF_GRANT"), ("ug-acl","B_OUT_UG_SELF_GRANT"),
        ("ug-version","B_OUT_UG_SELF_FORMAT"), ("ug-direct","B_OUT_UG_SELF_GRANT"), ("ug-io","B_OUT_UG_SELF_IO"),
        ("ug-child-before","A_MAKE_UG_SELF_GRANT"),("ug-child-after","A_IN_UG_SELF_GRANT"),
    ]:
        simulated=scenario.startswith("ug-") or scenario=="strict-projected"
        if simulated and not SIM:
            continue
        base=tmp/("ll-acl-deny-"+scenario)
        base.mkdir()
        locations=[base/x for x in ("data","private","Apps","backups")]
        sudo("install","-d","-m","0755",*locations)
        acl_fixture(base,scenario)
        interrupted=scenario.startswith("ug-child-")
        if interrupted:
            sudo("touch",base/"Apps"/("lab-child-"+scenario.split("-")[-1]))
        before=acl_fixture(base,"tree")
        snapshot=acl_fixture(base,"snapshot")
        image=SIM if simulated else IMAGE
        command="start-nas-managed-new"
        if scenario in ("child-foreign","unmarked","unexpected-inner","ug-hidden"): command="start-nas-managed"
        if scenario.startswith("strict-"): command="start-storage" # explicit environment must not opt in
        mounts=[]
        for folder in locations:
            mounts.extend(["--mount",f"type=bind,src={folder},dst=/{folder.name.lower()}"])
        invocation=["docker","run","--rm","--network=none","--pull=never","--read-only","--no-healthcheck",
            "--user=0:0","--cap-drop=ALL","--security-opt=no-new-privileges:true",
            "--cap-add=CHOWN","--cap-add=SETGID","--cap-add=SETUID","--cap-add=SETPCAP",
            *mounts,"-e","ADMIN_IP=192.168.1.20","-e","NAS_MANAGED=true","-e","LAYOLINK_STORAGE_MODE=nas-managed",
            image,command]
        result=subprocess.run(invocation,capture_output=True,text=True,timeout=20)
        output=result.stdout+result.stderr
        codes=re.findall(r"^STORAGE ([A-Z0-9_]+)$",output,re.M)
        assert result.returncode==1 and codes==[expected],(scenario,expected,codes,result.returncode)
        if interrupted:
            first=scenario.endswith("before")
            for i,p in enumerate(locations[:2]):
                if first and i:
                    assert not list(p.iterdir())
                    continue
                child=p/".layolink-store"
                assert list(p.iterdir())==[child] and not sudo("ls","-A",child)
                assert sudo("stat","-c","%u:%g:%a",child)==("0:0:700" if first else "1000:1000:700")
            assert snapshot==acl_fixture(base,"snapshot")
            before=acl_fixture(base,"tree")
            retry=subprocess.run(invocation,capture_output=True,text=True,timeout=20)
            recover="NAS_EMPTY_A_ONLY" if first else "NAS_EMPTY_BOTH"
            assert retry.returncode==1 and re.findall(r"^STORAGE ([A-Z0-9_]+)$",retry.stdout+retry.stderr,re.M)==[recover]
            print("PASS actual interrupted creation, next enrollment stopped without touching residuals",recover,flush=True)
        assert before==acl_fixture(base,"tree")
        assert all(value not in output for value in ("not-exported","user.lab","认领码","SHA-256",str(base)))
        print("PASS protected refusal and log privacy",scenario,expected,flush=True)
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
        for mode in (("upgrade","projected","delegated","native") if SIM else ("native",)):
            isolated=base/mode
            isolated.mkdir()
            with bridge(isolated,managed=True) as (gw,ca):
                bind_cases(isolated,gw,ca,mode)
            print("PASS isolated CA and DNS counters, independent account",mode,flush=True)
