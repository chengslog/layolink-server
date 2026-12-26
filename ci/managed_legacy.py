"""Reproduce an old, pinned release on disposable bind directories only."""
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import plistlib
import re
import secrets
import struct
import subprocess
import tempfile
import zipfile

from container import PROJECT, SOURCE, docker, sudo, eventually


PREVIOUS = "ghcr.io/chengslog/layolink-server@sha256:8b0d00adae7640b68d449f6e26c740943aa2d0f983ba2a20ba0997f8f434a22f"


def admin_upload(s, expected, issue=None):
    # Synthetic bytes only. No signed client or account is involved.
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w") as ipa:
        ipa.writestr("Payload/Demo.app/Info.plist", plistlib.dumps({
            "CFBundlePackageType": "APPL", "CFBundleIdentifier": "com.chengslog.chaoxi",
            "CFBundleShortVersionString": "1.0", "CFBundleVersion": "1", "CFBundleExecutable": "Demo",
        }, fmt=plistlib.FMT_BINARY))
        ipa.writestr("Payload/Demo.app/Demo", struct.pack("<10I", 0xfeedfacf, 0x100000c, 0, 2, 1, 72,
                                                         0, 0, 0x19, 72) + bytes(64))
    blob = package.getvalue()
    boundary = secrets.token_hex(16)
    body = (f'--{boundary}\r\nContent-Disposition: form-data; name="ipa"; filename="fixture-unsigned.ipa"\r\n\r\n'.encode()
            + blob + f'\r\n--{boundary}\r\nContent-Disposition: form-data; name="notes"\r\n\r\n17\r\n--{boundary}--\r\n'.encode())
    conn = http.client.HTTPConnection(s.ip)
    conn.sock = s.connect(admin=True)
    host = f"{s.gateway}:18444"
    try:
        conn.request("POST", "/api/app-upload", body, {
            "Host": host, "Origin": "https://" + host, "X-LayoLink": "1", "Cookie": s.cookie,
            "X-CSRF": s.csrf, "Content-Type": "multipart/form-data; boundary=" + boundary})
        result = conn.getresponse()
        assert result.status == expected, (expected, result.status)
        payload = json.loads(result.read())
        if expected == 201:
            assert payload["sha256"] == hashlib.sha256(blob).hexdigest()
            assert payload["buildVersion"] == "1" and payload["localizedDescription"] == "17"
            return payload, blob
        assert payload == issue
    finally:
        conn.close()


def sync_fixture(s, phone, token):
    epoch=s.rpc("init",token)["epoch"]
    packet={"format":1,"direction":"chaoxi-desktop-v1","transfer":"initial","profile":"compat","companyOrder":["s"],
            "snapshot":{"schema":1,"complete":True,"source":"siyuan-export-v1","zone":"Asia/Shanghai","day":"2026-12-23","seq":1,
            "feeds":{"market":{},"rates":{"CNY":1}},"things":{"tasks":[{"id":"t","order":0,"title":"synthetic","status":"todo"}],"projects":[],"areas":[],"tags":[]},
            "journal":{"stocks":[{"id":"s","name":"demo","market":"A","code":"01000","currency":"CNY","status":"holding"}],"entries":[],"plans":[],"articles":[]}}}
    assert s.rpc("push",token,{"id":"initial","seed":packet,"n":1,"epoch":epoch,"after":0})["rev"]==1
    saved=s.rpc("init",phone)["view"]["packet"]
    assert saved["snapshot"]["things"]["tasks"][0]["title"]=="synthetic"
    print("PASS initial claim, two devices, actual HTTPS snapshot push/read via mock DNS and CA")
    return epoch, saved

def verify_backup(backup, plan, mode):
    cipher=subprocess.check_output(["sudo","-n","cat",backup],stderr=subprocess.PIPE)
    packet=plan["pass"].encode()+b"\n"+cipher
    check=subprocess.run([os.environ["GO_SERVER"],"-test.run=^TestManagedBackupReader$","-test.timeout=2m"],
                         env=dict(os.environ,LAYOLINK_MANAGED_TEST_SNAPSHOT="yes"),
                         input=packet,capture_output=True,timeout=130)
    assert check.returncode==0 and b"PASS" in check.stdout and b"no tests to run" not in check.stderr
    print("PASS decrypt isolated age archive, SQLite integrity, both device rows and events",mode,flush=True)


def original_failure(s, apps, backups):
    assert all(not list(p.iterdir()) and sudo("stat", "-c", "%u:%g:%a", p) == "0:0:755" for p in (apps,backups))
    assert not s.admin("status")["apps"]["versions"]
    admin_upload(s,503,{"error":"unavailable"})
    plan={"operation":"save","revision":0,"at":"03:00","keep":2,"pass":secrets.token_urlsafe(28)}
    assert s.admin("schedule",plan,expected=422)=={"error":"schedule_write","failure":{"step":"probe_create","reason":"denied"}}
    assert not s.admin("status")["apps"]["versions"]
    assert all(not list(p.iterdir()) for p in (apps,backups))
    assert docker("inspect","--format","{{.State.Health.Status}}",s.id)=="healthy"
    print("PASS v1.3.23 healthy with empty Docker-created 0:0:0755 Apps and backups; admin upload 503 unavailable, empty history, backup 422 denied",flush=True)


def verify_previous():
    assert os.environ.get("GITHUB_ACTIONS")=="true" and not os.environ.get("GH_TOKEN") and not os.environ.get("DOCKER_CONFIG")
    obj=json.loads(docker("image","inspect",PREVIOUS))[0]
    assert PREVIOUS in obj["RepoDigests"] and obj["Os"]=="linux" and obj["Architecture"]=="amd64"
    assert not obj["Config"].get("Volumes")
    labels=obj["Config"]["Labels"]
    assert labels["org.opencontainers.image.revision"]=="984e82197e1b0bb71fbb02677e911bcd07248676"
    assert labels["org.opencontainers.image.version"]=="v1.3.23"
    print("PASS pinned v1.3.23 linux/amd64 OCI revision and digest",PREVIOUS,flush=True)


def reproduce():
    from managed_check import ManagedStack
    verify_previous()
    name=PROJECT+"-base"
    docker("network","create","--internal","--ipv6",name)
    try:
        net=json.loads(docker("network","inspect",name))[0]
        assert net["Internal"]
        gateway=next(x["Gateway"] for x in net["IPAM"]["Config"] if ":" not in x["Subnet"])
        os.environ.update(FIXTURE_NETWORK=name,FIXTURE_IP=gateway)
        with tempfile.TemporaryDirectory(prefix="aux-baseline-") as tmp:
            base=Path(tmp)
            s=ManagedStack.__new__(ManagedStack)
            s.gateway,s.file,s.csrf,s.cookie=gateway,base/"compose.yaml","",""
            text=(SOURCE/"compose.managed-new.yaml").read_text()
            s.file.write_text(text.replace("ghcr.io/chengslog/layolink-server:latest",PREVIOUS).replace("pull_policy: always","pull_policy: never"))
            paths=[base/n for n in ("data","private","Apps","backups")]
            assert not any(p.exists() for p in paths)
            try:
                s.dc("up","-d","--no-build","--pull","never")
                s.id,=s.dc("ps","-aq").splitlines()
                detail=json.loads(docker("inspect",s.id))[0]
                assert not detail["HostConfig"]["Privileged"] and not detail["HostConfig"]["PortBindings"]
                assert len(detail["Mounts"])==4 and all(d["Type"]=="bind" for d in detail["Mounts"])
                assert {a["Source"] for a in detail["Mounts"]}=={str(p) for p in paths}
                s.ip=detail["NetworkSettings"]["Networks"][name]["IPAddress"]
                eventually(lambda: docker("inspect","--format","{{.State.Health.Status}}",s.id)=="healthy",40)
                s.fp=re.search(r"SHA-256 ([0-9A-F]{64})",s.logs()).group(1)
                assert s.admin("session",method="GET")["release"]=="v1.3.23"
                code=re.search(r"一次性认领码 ([0-9A-F]{24})",s.logs()).group(1)
                s.csrf=s.admin("claim",{"code":code,"password":secrets.token_urlsafe(28)})["csrf"]
                original_failure(s,*paths[2:])
            finally:
                s.dc("down")
                sudo("chown","-R","--no-dereference",f"{os.getuid()}:{os.getgid()}",base)
    finally:
        docker("network","rm",name)


if __name__=="__main__":
    reproduce()
