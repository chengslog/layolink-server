"""One real container, no host port publishing and no external network route.
The fake CA and AliDNS APIs listen only on a throwaway internal bridge.
"""
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import contextmanager
import hashlib
import base64
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import tempfile
import time

from package import render, SOURCE
from acl import invoke as acl_fixture

PROJECT = "ll-" + secrets.token_hex(6)
IMAGE = os.environ["LAYOLINK_IMAGE"]
assert os.environ.get("GITHUB_ACTIONS") == "true"
assert re.fullmatch("ll-[0-9a-f]{12}", PROJECT)


def run(*cmd, capture=True, check=True):
    p = subprocess.run(cmd, capture_output=capture, check=False, encoding="utf-8")
    if check and p.returncode:
        if cmd[0] == "docker" and p.stderr:
            print(p.stderr[-1800:], flush=True)
        p.check_returncode()
    return (p.stdout or "").strip()


def docker(*cmd, **kwargs):
    return run("docker", *cmd, **kwargs)


def sudo(*args):
    return run("sudo", "-n", *args)


def eventually(condition, seconds=45):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if res := condition():
                return res
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(1)
    raise TimeoutError("readiness check timed out")


@contextmanager
def bridge(tmp):
    name = PROJECT + "-isolated"
    docker("network", "create", "--internal", "--ipv6", name)
    try:
        net = json.loads(docker("network", "inspect", name))[0]
        assert net["Internal"] and net["EnableIPv6"]
        ip = next(pool["Gateway"] for pool in net["IPAM"]["Config"] if ":" not in pool["Subnet"])
        assert ipaddress.ip_address(ip).is_private and ip.startswith(("10.", "172.", "192.168."))
        root = tmp / "root.crt"
        os.environ.update(FIXTURE_IP=ip, FIXTURE_CA=str(root), FIXTURE_NETWORK=name)
        (tmp / "mode").write_text("short")
        proc = subprocess.Popen([os.environ["GO_SERVER"], "-test.run=^TestIsolatedEdge$", "-test.timeout=9m"],
                                env=dict(os.environ, LAYOLINK_EDGE_IP=ip, LAYOLINK_EDGE_DIR=str(tmp)))
        try:
            eventually(lambda: root.is_file() and proc.poll() is None, 15)
            root.chmod(0o644)
            yield ip, root
        finally:
            (tmp / "stop").touch()
            code = proc.wait(timeout=20)
        assert code == 0
    finally:
        docker("network", "rm", name)


def volume_path(name):
    assert name.startswith(PROJECT + "_") and re.fullmatch("[a-z0-9_-]+", name)
    vol = json.loads(docker("volume", "inspect", name))[0]
    path = Path(vol["Mountpoint"])
    assert vol["Driver"] == "local" and not vol["Options"] and path.is_absolute()
    assert path.name == "_data" and path.parent.name == name
    return path


def new_volume(short):
    name = PROJECT + "_" + short
    assert docker("volume", "create", name) == name
    return volume_path(name)


@contextmanager
def old_volumes(tmp):
    old = tmp / "source"
    old.mkdir()
    run("node", "ci/roundtrip.mjs", "seed", old)
    data = new_volume("sync_data")
    tls = new_volume("tls_bundle")
    try:
        sudo("cp", "-a", str(old / "data") + "/.", str(data))
        sudo("chown", "-R", "1000:1000", str(data), str(tls))
        sudo("chmod", "770", str(data), str(tls))
        def checksums():
            return sudo("find", str(data), "-type", "f", "-exec", "sha256sum", "{}", ";")
        before = checksums()
        assert "sync.db" in before and "sync.db-wal" in before
        # Simulate refreshing a cached Node :latest in place, and accidentally
        # pointing a new Go project at the old /data. Neither may open the DB.
        for extra, error in [([], "ADMIN_IP"), (["-e", "ADMIN_IP=192.168.1.20"], "数据卷与配置卷不配对")]:
            result = subprocess.run([
                "docker", "run", "--rm", "--network", "none", "--pull", "never",
                "--read-only", "--cap-drop", "ALL", "--user", "1000:1000",
                "--tmpfs", "/private:uid=1000,gid=1000,mode=0700",
                "--mount", f"type=volume,src={PROJECT}_sync_data,dst=/data", *extra, IMAGE,
            ], capture_output=True, text=True, timeout=25)
            assert result.returncode == 1 and error in result.stderr
            assert "认领码" not in result.stdout + result.stderr and checksums() == before
        print("PASS accidental in-place Node latest refresh refused before any original data or WAL changed")
        yield old
        assert checksums() == before, "legacy data changed"
        print("PASS original bc8dcb7 files and WAL byte-identical")
    finally:
        docker("volume", "rm", PROJECT + "_sync_data", PROJECT + "_tls_bundle", check=False)


def directory_cases(tmp):
    base = tmp / "directory-cases"
    base.mkdir()
    apps, backups = base / "Apps", base / "backups"
    sudo("install", "-d", "-m", "0755", apps, backups)

    def probe(source=apps, mode="rw", extra=()):
        return docker("run", "--rm", "--network=none", "--read-only", "--no-healthcheck",
                      "--user=0:0", "--security-opt=no-new-privileges:true", "--cap-drop=ALL",
                      "--cap-add=CHOWN", "--cap-add=SETUID", "--cap-add=SETGID",
                      "-v", f"{source}:/apps:{mode}", "-v", f"{backups}:/backups",
                      IMAGE, "init-directories", "Apps", *extra)

    def state(folder):
        return sudo("stat", "-c", "%u:%g:%a", folder)

    other = base / "other"
    sudo("install", "-d", "-m", "0755", other)
    probe(other)
    assert state(other) == "0:0:755" and state(backups) == "0:0:755"
    probe(mode="ro")
    assert state(apps) == "0:0:755"
    sudo("chmod", "775", apps)
    probe()
    assert state(apps) == "0:0:775"
    sudo("chmod", "755", apps)
    sudo("ln", "-s", "../backups", apps / ".existing")
    print(probe(extra=("backups",)), flush=True)
    assert state(apps) == "0:0:755" and (apps / ".existing").is_symlink()
    assert state(backups) == "1000:0:755" and not list(backups.iterdir())
    before = backups.stat().st_ctime_ns
    probe(extra=("backups",))
    assert backups.stat().st_ctime_ns == before
    sudo("chown", f"{os.getuid()}:{os.getgid()}", apps, backups, other)
    print("PASS directory guard, wrong source, read-only, mode, hidden link, optional backup and idempotence")


class Stack:
    def __init__(self, tmp, gateway, root, migration, *, include_tls=True):
        self.tmp = tmp
        self.gateway = gateway
        self.root = root
        self.file = tmp / ("upgrade.yaml" if migration else "new.yaml")
        raw = render(IMAGE, migration, include_tls=include_tls).replace("name: layolink_", "name: " + PROJECT + "_")
        self.legacy_mounts = ({"/legacy", "/legacy-tls"} if include_tls else {"/legacy"}) if migration else set()
        self.file.write_text(raw)
        cfg = json.loads(docker("compose", "-p", PROJECT, "-f", self.file, "config", "--format", "json"))
        assert set(cfg["services"]) == {"layolink", "directory-init"}
        spec = cfg["services"]["layolink"]
        assert not spec.get("build") and spec["image"] == IMAGE
        assert set((p["host_ip"], str(p["published"]), p["target"]) for p in spec["ports"]) == {
            ("192.168.1.20", "18444", 18444), ("::", "18443", 8443)}
        self.password = secrets.token_urlsafe(27)
        self.csrf, self.cookie = "", ""
        self.fp = ""
        self.migration = migration

    def dc(self, *cmd, **kwargs):
        return docker("compose", "-p", PROJECT, "-f", self.file, "-f", SOURCE / "ci/single.yaml", *cmd, **kwargs)

    def logs(self):
        proc = subprocess.run(["docker", "logs", self.id], text=True, capture_output=True, check=True)
        return proc.stdout + proc.stderr

    def start(self, fresh=True, *, apps_mounted=True):
        spec = json.loads(self.dc("config", "--format", "json"))
        assert not spec["services"]["layolink"].get("ports")
        self.dc("create", "--no-build", "--pull", "never")
        self.id = self.dc("ps", "-aq", "layolink")
        assert self.id and len(self.id.splitlines()) == 1
        self.data, self.private = [volume_path(PROJECT + "_" + name) for name in ("go_data", "go_private")]
        if fresh:
            for volume in [self.data, self.private]:
                assert sudo("stat", "-c", "%u:%g", str(volume)) == "1000:1000"
                sudo("chmod", "770", str(volume))  # only disposable test volumes
            if not self.migration:
                sudo("chmod", "500", self.private)
                docker("start", self.id)
                eventually(lambda: docker("inspect", "--format", "{{.State.Status}}", self.id) == "exited", 15)
                assert "配置卷不可写" in self.logs() and "认领码" not in self.logs()
                assert sudo("stat", "-c", "%a", self.private) == "500"
                sudo("chmod", "770", self.private)
                print("PASS read-only private volume prevented startup and was not chmodded by service")
        self.dc("start")
        detail = json.loads(docker("inspect", self.id))[0]
        if apps_mounted:
            init = json.loads(docker("inspect", self.dc("ps", "-aq", "directory-init")))[0]
            assert init["State"]["Status"] == "exited" and init["State"]["ExitCode"] == 0
            assert init["State"]["FinishedAt"] <= detail["State"]["StartedAt"]
            host = init["HostConfig"]
            assert init["Image"] == detail["Image"] and init["Config"]["User"] == "0:0"
            assert host["NetworkMode"] == "none" and host["ReadonlyRootfs"] and not host["Privileged"]
            assert {c.removeprefix("CAP_") for c in host["CapAdd"]} == {"CHOWN", "SETUID", "SETGID"}
            assert {c.removeprefix("CAP_") for c in host["CapDrop"]} == {"ALL"}
            assert "no-new-privileges" in str(host["SecurityOpt"])
            assert all(m["Type"] == "bind" and m["Destination"] in ("/apps", "/backups") for m in init["Mounts"])
            if fresh and not self.migration:
                assert sudo("stat", "-c", "%u:%g:%a", self.tmp / "Apps") == "1000:0:755"
                print("PASS isolated directory-init completed before server, empty root Apps repaired")
        assert detail["Config"]["User"] == "1000:1000"
        assert detail["Config"]["Entrypoint"] == ["/layolink"]
        assert detail["HostConfig"]["ReadonlyRootfs"] and not detail["HostConfig"]["PortBindings"]
        assert list(detail["NetworkSettings"]["Networks"]) == [os.environ["FIXTURE_NETWORK"]]
        interface = next(iter(detail["NetworkSettings"]["Networks"].values()))
        self.ip = interface["IPAddress"]
        self.ip6 = interface["GlobalIPv6Address"]
        assert ipaddress.ip_address(self.ip).is_private
        assert ipaddress.IPv6Address(self.ip6).is_private
        mounts = [m for m in detail["Mounts"] if m["Destination"] == "/apps"]
        if apps_mounted:
            apps, = mounts
            assert apps["Type"] == "bind" and apps["RW"] and Path(apps["Source"]) == self.tmp / "Apps"
        else:
            assert not mounts
        old = [m for m in detail["Mounts"] if m["Destination"].startswith("/legacy")]
        assert {m["Destination"] for m in old} == self.legacy_mounts and all(not m["RW"] for m in old)
        fp = eventually(lambda: re.search(r"SHA-256 ([0-9A-F]{64})", self.logs()), 20).group(1)
        assert not self.fp or self.fp == fp
        self.fp = fp
        try:
            with socket.create_connection((self.ip6, 18444), timeout=3):
                raise AssertionError("admin listener exposed on IPv6")
        except ConnectionRefusedError:
            pass
        assert self.admin("health", method="GET") == {"ok": True}
        docker("exec", self.id, "/layolink", "probe")
        status = sudo("cat", f"/proc/{detail['State']['Pid']}/status")
        fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
        assert all(set(fields[k].split()) == {"1000"} for k in ("Uid", "Gid"))
        assert all(int(fields[k], 16) == 0 for k in ("CapEff", "CapPrm", "CapBnd", "CapAmb"))
        assert fields["NoNewPrivs"].strip() == "1"
        assert len(self.dc("ps", "-q").splitlines()) == 1
        assert sudo("stat", "-c", "%a", self.data) == "770"
        assert sudo("stat", "-c", "%a", self.private) == "770"
        assert sudo("stat", "-c", "%a", self.private / "layolink/master") == "600"
        session = self.admin("session", method="GET")
        assert session["claimed"] == (not fresh)
        assert session["version"] == os.environ["GITHUB_SHA"] and session["release"] == os.environ["RELEASE_VERSION"]
        if fresh:
            code = re.search(r"一次性认领码 ([0-9A-F]{24})", self.logs()).group(1)
            self.csrf = self.admin("claim", {"code": code, "password": self.password})["csrf"]
        else:
            assert "一次性认领码" not in self.logs()
            self.admin("status", expected=401)
            self.csrf = self.admin("login", {"password": self.password})["csrf"]
        status = self.admin("status")
        assert status["migrated"] == self.migration
        return status

    def admin(self, action, data=None, method="POST", expected=200):
        path = "/health" if action == "health" else "/api/" + action
        return self.send(path, method, data or {}, expected, admin=True)

    def rpc(self, method, token, data=None, expected=200):
        return self.send("/v1/" + method, "POST", data or {}, expected, token=token)

    def connect(self, admin=False, ipv4=False, dav=False):
        port, name = (18444, self.gateway) if admin else (8443, "sync.example.test")
        if dav:
            port = 8445
        if admin:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # verify the exact fingerprint below
        else:
            ctx = ssl.create_default_context(cafile=str(self.root))
        s = socket.create_connection((self.ip if admin or ipv4 else self.ip6, port), timeout=8)
        conn = ctx.wrap_socket(s, server_hostname=name)
        if admin:
            assert hashlib.sha256(conn.getpeercert(True)).hexdigest().upper() == self.fp
        return conn

    def send(self, path, method, data, expected, admin=False, token=""):
        host = f"{self.gateway}:18444" if admin else "sync.example.test:18443"
        headers = {"Host": host, "Content-Type": "application/json"}
        if admin:
            headers.update({"Origin": "https://" + host, "X-LayoLink": "1", "X-CSRF": self.csrf, "Cookie": self.cookie})
        elif token:
            headers["Authorization"] = "Bearer " + token
        conn = http.client.HTTPConnection(self.ip)
        conn.sock = self.connect(admin)
        try:
            conn.request(method, path, json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode(), headers)
            res = conn.getresponse()
            assert res.status == expected, (path, res.status, expected)
            if admin and res.getheader("Set-Cookie"):
                raw = res.getheader("Set-Cookie")
                assert "HttpOnly" in raw and "Secure" in raw and "SameSite=Strict" in raw
                self.cookie = raw.split(";")[0]
            return json.loads(res.read())
        finally:
            conn.close()

    def recreate(self):
        before = self.id
        self.dc("kill", "-s", "SIGKILL", "layolink")
        self.dc("rm", "-f", "layolink")
        status = self.start(False)
        assert before != self.id
        return status

    def dav_locked(self):
        try:
            self.connect(dav=True).close()
        except (ssl.SSLError, ConnectionResetError):
            return
        raise AssertionError("disabled WebDAV completed TLS")

    def dav(self, method, path, expected, data=None, authenticated=True, **extra):
        conn = http.client.HTTPConnection(self.ip6, 8445)
        conn.sock = self.connect(dav=True)
        headers = {"Host": "sync.example.test:18445", **extra}
        if authenticated:
            headers["Authorization"] = "Basic " + base64.b64encode(b"client:fixture-only").decode()
        try:
            conn.request(method, path, data, headers)
            res = conn.getresponse()
            assert res.status == expected, (method, res.status, expected)
            assert not res.getheader("Set-Cookie")
            return res.read()
        finally:
            conn.close()

    def ensure_safe_logs(self, *values):
        logs = self.logs()
        for text in [self.password, self.csrf, self.cookie, "fake-id-12345", "dummy-password-3456",
                     "DO-NOT-ECHO", "PRIVATE KEY", "Authorization:", *values]:
            assert not text or text not in logs, "sensitive log"

    def first_launch(self):
        state = self.start()
        assert not state["certificate"]["configured"] and not state["devices"]
        assert not state["schedule"]["enabled"] and not state["schedule"]["mounted"]
        try:
            self.connect().close()
        except ssl.SSLError:
            pass
        else:
            raise AssertionError("TLS was active before signing")
        data = {"id": "new-phone", "role": "editor"}
        token = self.admin("register", data)["token"]
        self.ensure_safe_logs(token)
        after = self.recreate()
        assert after["devices"][0]["id"] == "new-phone"
        self.admin("revoke", data)
        assert self.admin("status")["devices"][0]["revoked"]
        self.ensure_safe_logs(token)
        print("PASS one UID 1000 container, 0770 parent unchanged, private 0600 keys, no published ports, claim and forced recreation")
        self.directory_backup()

    def directory_backup(self):
        # This directory only exists inside the disposable CI fixture. The
        # service must not chmod a NAS directory to bypass a read-only ACL.
        folder = self.tmp / "backup"
        folder.mkdir(mode=0o700)
        original = folder.stat()
        manifest = self.file.read_text()
        self.file.write_text(manifest.replace("      - go_private:/private\n",
                                             "      - go_private:/private\n      - ./backup:/backups\n"))
        secret = secrets.token_urlsafe(27)
        plan = {"operation": "save", "revision": 0, "at": "03:00", "keep": 1, "pass": secret}
        try:
            sudo("chown", "1000:1000", folder)
            sudo("chmod", "500", folder)
            status = self.recreate()
            assert status["schedule"]["mounted"] and status["devices"][0]["id"] == "new-phone"
            denied = self.admin("schedule", plan, expected=422)
            assert denied == {"error": "schedule_write", "failure": {"step": "probe_create", "reason": "denied"}}
            assert sudo("stat", "-c", "%a", folder) == "500"
            sudo("chmod", "700", folder)
            writable = self.file.read_text()
            self.file.write_text(writable.replace("./backup:/backups", "./backup:/backups:ro"))
            self.recreate()
            readonly = self.admin("schedule", plan, expected=422)
            assert readonly == {"error": "schedule_write", "failure": {"step": "probe_create", "reason": "readonly"}}
            self.file.write_text(writable)
            self.recreate()
            self.admin("schedule", plan)

            def success(previous=""):
                schedule = self.admin("status")["schedule"]
                assert secret not in json.dumps(schedule)
                if schedule["running"] or schedule["queued"]:
                    return None
                assert not schedule["issue"] and "failure" not in schedule
                if schedule.get("file") and schedule["file"] != previous and not schedule["running"]:
                    assert re.fullmatch(r"layolink-\d{8}-\d{6}-[0-9a-f]{16}\.db\.age", schedule["file"])
                    return schedule["file"]

            first = eventually(success)
            assert sudo("stat", "-c", "%u:%g:%a", folder / first) == "1000:1000:600"
            assert sudo("head", "-c", "21", folder / first) == "age-encryption.org/v1"
            restored = self.recreate()["schedule"]
            assert restored["enabled"] and restored["file"] == first
            sudo("chmod", "500", folder)
            self.admin("schedule", {"operation": "run", "revision": restored["revision"]})

            def failed():
                state = self.admin("status")["schedule"]
                return state if state["issue"] and not state["running"] else None

            failed_run = eventually(failed)
            assert failed_run["issue"] == "schedule_write" and failed_run["file"] == first
            assert failed_run["failure"] == {"step": "create", "reason": "denied"}
            sudo("chmod", "700", folder)
            self.admin("schedule", {"operation": "run", "revision": restored["revision"]})
            latest = eventually(lambda: success(first))
            assert sudo("ls", "-A", folder) == latest
            self.ensure_safe_logs(secret)
            print("PASS optional backup bind, UID 1000 denial, read-only bind, retry, encryption, restart and rotation")
        finally:
            sudo("chown", f"{original.st_uid}:{original.st_gid}", folder)
            folder.chmod(0o700)

    def data_only(self):
        before = self.start()
        assert before["rev"] == 2 and before["pending"]["rev"] == 2 and len(before["devices"]) == 3
        assert not before["certificate"]["configured"]
        self.dc("stop")
        self.dc("rm", "-f", "layolink")
        # Switch the same project to its regular two-volume manifest after
        # migration. Its administrator and the pending operation must survive.
        self.dc("rm", "-f", "directory-init")
        legacy = render(IMAGE).split("  directory-init:\n    image:", 1)[0]
        legacy = legacy.split("    depends_on:", 1)[0] + "    platform:" + legacy.split("    platform:", 1)[1]
        self.file.write_text(legacy.replace("      - ./Apps:/apps\n", "") + "volumes:\n  go_data: {}\n  go_private: {}\n")
        self.legacy_mounts = set()
        after = self.start(False, apps_mounted=False)
        assert after["apps"]["issue"] == "apps_folder"
        self.admin("apps", {"operation": "publisher"}, expected=422)
        print("PASS existing two-volume deployment without Apps, publisher unavailable")
        for key in ["rev", "pending", "devices", "confirmed"]:
            assert before[key] == after[key]
        print("PASS data-only read-only import, detached legacy mount and reused both Go volumes with existing admin and devices")

    def app_release(self, token, denied=False):
        import io
        import plistlib
        import struct
        import zipfile

        package = io.BytesIO()
        with zipfile.ZipFile(package, "w") as ipa:
            ipa.writestr("Payload/Demo.app/Info.plist", plistlib.dumps({
                "CFBundlePackageType": "APPL", "CFBundleIdentifier": "com.chengslog.chaoxi",
                "CFBundleShortVersionString": "1.0", "CFBundleVersion": "1", "CFBundleExecutable": "Demo",
            }, fmt=plistlib.FMT_BINARY))
            ipa.writestr("Payload/Demo.app/Demo", struct.pack("<10I", 0xfeedfacf, 0x100000c, 0, 2, 1, 72,
                                                             0, 0, 0x19, 72) + bytes(64))
        publisher = self.admin("apps", {"operation": "publisher"})["publisher"]
        boundary = secrets.token_hex(16)
        body = (f'--{boundary}\r\nContent-Disposition: form-data; name="ipa"; filename="demo.ipa"\r\n\r\n'.encode()
                + package.getvalue() + f'\r\n--{boundary}\r\nContent-Disposition: form-data; name="notes"\r\n\r\ntest\r\n--{boundary}--\r\n'.encode())
        self.send("/api/apps/layolink/latest", "GET", {}, 401, token=publisher)
        self.send("/api/apps/layolink/releases", "POST", {}, 401, token=token)
        conn = http.client.HTTPConnection(self.ip)
        conn.sock = self.connect()
        try:
            conn.request("POST", "/api/apps/layolink/releases", body, {
                "Host": "sync.example.test:18443", "Authorization": "Bearer " + publisher,
                "Content-Type": "multipart/form-data; boundary=" + boundary})
            res = conn.getresponse()
            if denied:
                assert res.status >= 500, res.status
                print("PASS unwritable Apps upload refused", res.status)
                return
            assert res.status == 201
            release = json.loads(res.read())
        finally:
            conn.close()
        latest = self.send("/api/apps/layolink/latest", "GET", {}, 200, token=token)
        assert latest["build"] == 1 and latest["notes"] == "test"
        assert latest["downloadURL"].endswith(release["downloadURL"])
        readonly = latest["sourceURL"].split("/")[-2]
        self.send("/api/apps/layolink/latest", "GET", {}, 401, token=readonly)
        self.send("/api/apps/layolink/releases", "POST", {}, 401, token=readonly)
        self.ensure_safe_logs(publisher, token, readonly)
        source = sudo("cat", self.tmp / "Apps" / "source.json")
        assert not any(key in source for key in (publisher, token, readonly))
        assert sudo("cat", self.tmp / "Apps" / Path(release["downloadURL"]).parent / "notes.txt") == "test"
        print("PASS publisher, pairing and read tokens isolated, no credentials in disk manifest or logs")
        return latest, package.getvalue()

    def verify_app(self, token, latest, package):
        from urllib.parse import urlsplit
        assert self.send("/api/apps/layolink/latest", "GET", {}, 200, token=token) == latest
        for key in ("sourceURL", "downloadURL"):
            conn = http.client.HTTPConnection(self.ip)
            conn.sock = self.connect()
            try:
                url = urlsplit(latest[key])
                assert url.netloc == "sync.example.test:18443"
                conn.request("GET", url.path, headers={"Host": url.netloc})
                res = conn.getresponse()
                assert res.status == 200
                data = res.read()
                if key == "downloadURL":
                    assert data == package
                else:
                    version = json.loads(data)["apps"][0]["versions"][0]
                    assert version["downloadURL"] == latest["downloadURL"]
                    assert version["sha256"] == hashlib.sha256(package).hexdigest()
                    assert version["size"] == len(package) and version["buildVersion"] == "1"
            finally:
                conn.close()
        self.admin("apps", {"operation": "rotate"})
        for key in ("sourceURL", "downloadURL"):
            self.send(urlsplit(latest[key]).path, "GET", {}, 404)
        print("PASS Apps bind, HTTPS private source, exact IPA and read link revocation after recreation, SHA-256", hashlib.sha256(package).hexdigest())


    def upgrade(self, old):
        backup = self.tmp / "backup"
        files = list(backup.glob("*.age"))
        assert len(files) == 1
        original = sudo("sha256sum", files[0]).split()[0]
        sudo("chown", "1000:1000", self.tmp / "Apps", backup)
        self.file.write_text(self.file.read_text().replace("      - ./Apps:/apps\n", "      - ./Apps:/apps\n      - ./backup:/backups\n"))
        f = json.loads((old / "fixture.json").read_text())
        state = self.start()
        assert state["rev"] == 2 and state["pending"]["rev"] == 2 and len(state["devices"]) == 3
        cfg = {"domain": "sync.example.test", "zone": "example.test", "wait": 30,
               "access": "fake-id-12345", "secret": "dummy-password-3456"}
        self.admin("configure", cfg, expected=422)
        self.admin("configure", dict(cfg, accepted=True))
        def checked(stage):
            status = self.admin("status")["certificate"]
            if not status["busy"] and "失败" in status["stage"] and stage != status["stage"]:
                raise RuntimeError("unexpected certificate stage: " + status["stage"])
            return not status["busy"] and status["stage"] == stage
        def serial():
            with self.connect() as sock:
                return sock.getpeercert()["serialNumber"]
        eventually(lambda: checked("证书已加载"), 90)
        first = serial()
        with self.connect(ipv4=True) as via_proxy:
            assert via_proxy.getpeercert()["serialNumber"] == first
        print("PASS native IPv6 HTTPS and IPv4 bridge TLS, no IPv6 management listener")
        self.dav_locked()
        dav = self.admin("status")["webdav"]
        assert dav["target"] == self.gateway + ":5006" and not dav["enabled"]
        intent = {"public": dav["public"], "revision": dav["revision"]}
        probe = self.admin("webdav", dict(intent, operation="inspect"))
        self.admin("webdav", dict(intent, operation="enable", confirmed=True, fingerprint=probe["fingerprint"]))
        self.dav("GET", "/", 401, authenticated=False)
        self.dav("GET", "/api/session", 404)
        self.dav("MKCOL", "/files/", 201)
        self.dav("PUT", "/files/one", 201, b"NAS relay fixture")
        self.dav("MOVE", "/files/one", 201, Destination="https://sync.example.test:18445/files/two")
        assert b"two" in self.dav("PROPFIND", "/files/", 207, Depth="1")
        assert self.dav("GET", "/files/two", 206, Range="bytes=0-2") == b"NAS"
        self.send("/api/session", "GET", {}, 404)
        self.rpc("init", "", expected=401)
        a, b, m = f["home"], f["laptop"], f["phone"]
        latest, package = self.app_release(m)
        ticket, queued = f["ticket"], f["mobileEdit"]
        assert self.rpc("push", m, queued)["retry"]
        assert len(self.rpc("pull", m, {"cursor": f["cursor"]})["events"]) == 1
        assert self.rpc("begin", a, ticket)["state"] == "inspect"
        self.rpc("begin", b, ticket, 409)
        packet = self.rpc("init", a)["view"]["packet"]
        assert self.rpc("confirm", a, dict(ticket, afterPacket=packet))["state"] == "done"
        (self.tmp / "mode").write_text("add")
        self.admin("renew")
        eventually(lambda: checked("添加 TXT失败"))
        assert first == serial()
        (self.tmp / "mode").write_text("normal")
        self.admin("renew")
        eventually(lambda: checked("证书已加载"), 90)
        second = serial()
        assert second != first
        with self.connect(dav=True) as sock:
            assert sock.getpeercert()["serialNumber"] == second
        edit = dict(queued, id="new-edit", n=2, changes=[{"kind": "tasks", "id": "t", "base": 2,
                                                        "value": dict(packet["snapshot"]["things"]["tasks"][0], title="Go edit")}])
        epoch = {"epoch": queued["epoch"]}
        watch = dict(epoch, rev=2)
        mobile = self.rpc("init", m)
        self.rpc("writeback", m, expected=403)
        writer = dict(epoch, verified=2, cursor=self.rpc("init", a)["cursor"])
        self.rpc("receipts", m, writer, 409)
        self.rpc("receipts", a, writer)
        with ThreadPoolExecutor(max_workers=2) as pool:
            listeners = [pool.submit(self.rpc, "watch", token, watch) for token in (a, m)]
            assert not wait(listeners, timeout=0.25).done
            assert self.rpc("push", m, edit)["rev"] == 3
            for listener in listeners:
                assert listener.result(timeout=3) == {"rev": 3}
        page = self.rpc("pull", m, {"cursor": mobile["cursor"]})
        assert page["rev"] == 3 and len(page["events"]) == 1 and not page["more"]
        proof = dict(epoch, verified=3, cursor=page["cursor"])
        self.rpc("receipts", b, proof, 409)
        summary = self.rpc("receipts", m, proof)
        assert summary["rev"] == 3
        assert {d["id"]: d["verified"] for d in summary["devices"]} == {
            "desktop-a": 2, "desktop-b": None, "phone": 3}
        assert self.rpc("writeback", a)["confirmed"] == 2
        print("PASS migrated editor and writer wake, cursor ownership and independent receipts over HTTPS")
        request = {"rev": 3, "request": "pending-go", "after": 2}
        assert self.rpc("reserve", b, request)["state"] == "reserved"
        assert self.rpc("begin", b, request)["state"] == "granted"
        self.ensure_safe_logs(a, b, m)
        restored = self.recreate()
        report = self.rpc("receipts", b, epoch)
        assert report["rev"] == 3
        assert {d["id"]: (d["verified"], d["presence"]) for d in report["devices"]} == {
            "desktop-a": (2, "unseen"), "desktop-b": (None, "online"), "phone": (3, "unseen")}
        assert self.rpc("watch", m, watch) == {"rev": 3}
        assert self.rpc("pull", m, {"cursor": mobile["cursor"]}) == page
        assert self.rpc("push", m, edit)["retry"]
        assert self.rpc("receipts", m, proof)["rev"] == 3
        print("PASS Compose SIGKILL/recreate preserved receipts, offline catch-up and legacy retry, reset presence")
        self.verify_app(m, latest, package)
        mounts = json.loads(docker("inspect", self.id))[0]["Mounts"]
        assert any(x["Destination"] == "/backups" and x["Type"] == "bind" and Path(x["Source"]) == backup for x in mounts)
        assert sudo("sha256sum", files[0]).split()[0] == original
        print("PASS sibling Apps and backup bind mounts, encrypted backup unchanged after recreation")
        assert restored["rev"] == 3 and restored["pending"]["rev"] == 3
        assert second == serial() and self.rpc("begin", b, request)["state"] == "inspect"
        assert restored["webdav"]["ready"]
        assert self.dav("GET", "/files/two", 200) == b"NAS relay fixture"
        self.dav("DELETE", "/files/two", 204)
        self.admin("webdav", {"operation": "disable", "revision": restored["webdav"]["revision"], "confirmed": True})
        self.dav_locked()
        self.ensure_safe_logs(a, b, m, "fixture-only", "/files/two", base64.b64encode(b"client:fixture-only").decode())
        print("PASS isolated single-container IPv6 HTTPS to IPv4 HTTPS WebDAV, separate port, authenticated file operations, certificate rotation, restart and disable")
        self.dc("stop")
        target = self.tmp / "rollback"
        target.mkdir()
        shutil.copyfile(old / "fixture.json", target / "fixture.json")
        sudo("cp", "-a", self.data, target / "data")
        sudo("chown", "-R", str(os.getuid()) + ":" + str(os.getgid()), target / "data")
        run("node", "ci/roundtrip.mjs", "rollback", target, capture=False)
        print("PASS isolated HTTPS ACME + signed AliDNS requests, failed renewal kept serial, hot reload, authenticated sync, dual-writer fencing, restart, safe logs")

    def teardown(self):
        self.dc("down", "-v", "--remove-orphans", check=False)


def acl_refusals(tmp):
    for scenario, reason in [("unsafe", "B_OUT_ACL_DEFAULT"), ("opaque", "A_OUT_ATTR_UNKNOWN"),
                             ("blocked", "B_OUT_TRAVERSE"), ("writable", "A_ROOT_MODE"),
                             ("other-side", "B_OUT_ATTR_UNKNOWN"), ("partial", "PAIR_PARTIAL"),
                             ("child-a", "A_IN_ATTR_UNKNOWN"), ("child-b", "B_IN_ATTR_UNKNOWN"),
                             ("unmarked", "A_TAG"), ("combined", "A_OUT_ATTR_UNKNOWN")]:
        base = tmp / ("ll-acl-" + scenario)
        base.mkdir()
        data, private = base / "data", base / "private"
        sudo("install", "-d", "-m", "0755", data, private)
        note = acl_fixture(base, scenario)
        if note:
            assert scenario == "combined" and note.splitlines() == ["standard runner lacks custom namespace"] * 2
            print("PASS both empty roots: native user ACL-like + other user metadata, custom namespace unsupported")
        before = acl_fixture(base, "tree")
        old = {"combined": "A_ATTR_UNKNOWN", "opaque": "A_ATTR_UNKNOWN", "other-side": "B_ATTR_UNKNOWN",
               "child-a": "A_ATTR_UNKNOWN", "child-b": "B_ATTR_UNKNOWN"}.get(scenario)
        for image, expected in [(os.environ["ACL_IMAGE"], old), (IMAGE, reason)]:
            if not expected:
                continue
            result = subprocess.run([
                "docker", "run", "--rm", "--network=none", "--pull=never", "--read-only", "--no-healthcheck",
                "--user=0:0", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                "--cap-add=CHOWN", "--cap-add=SETGID", "--cap-add=SETUID", "--cap-add=SETPCAP",
                "-v", f"{data}:/data", "-v", f"{private}:/private", "-e", "ADMIN_IP=192.168.1.20",
                image, "start-storage"], capture_output=True, text=True, timeout=20)
            assert result.returncode == 1 and "STORAGE " + expected + "\n" in result.stderr, expected
            assert before == acl_fixture(base, "tree")
            assert str(base) not in result.stderr and "认领码" not in result.stdout + result.stderr
            if image != IMAGE:
                print("PASS pinned v1.3.21", scenario, expected, flush=True)
        print("PASS ACL refused before mutation", scenario, reason, flush=True)
        # Release only this synthetic fixture to the runner for cleanup.
        sudo("chown", "-R", f"{os.getuid()}:{os.getgid()}", base)


def bind_cases(tmp, gateway, ca, mode):
    base = tmp / ("ll-acl-" + mode)
    base.mkdir()
    s = Stack.__new__(Stack)
    s.tmp,s.gateway,s.root,s.file=base,gateway,ca,base/"new.yaml"
    s.password,s.fp=secrets.token_urlsafe(28),""
    (tmp/"mode").write_text("normal")
    nested = mode in ("acl", "simple", "acl-upgrade")
    single = mode not in ("upgrade", "compat")
    image = {"upgrade": os.environ["UPGRADE_IMAGE"], "previous": os.environ["PRE_ACL_IMAGE"],
             "acl-upgrade": os.environ["ACL_IMAGE"]}.get(mode, IMAGE)

    def configure():
        text = (SOURCE / ("compose.single.yaml" if single else "compose.bind.yaml")).read_text()
        text=text.replace("restart: unless-stopped",'restart: "no"')
        s.file.write_text(text)
        config = json.loads(docker("compose", "-p", PROJECT, "-f", s.file, "config", "--format", "json"))
        spec = config["services"]["layolink"]
        assert spec["logging"]["options"] == {"max-size": "2m", "max-file": "2"}
        assert "driver" not in spec["logging"] and not config.get("volumes")
        assert {p["target"] for p in spec["ports"]} == {18444, 8443, 8445}
        assert all(x["pull_policy"] == "always" for x in config["services"].values())
        if single:
            assert set(config["services"]) == {"layolink"} and not spec.get("depends_on")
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
        if single:
            assert s.dc("ps", "-aq").splitlines() == [s.id]
            assert detail["Config"]["User"] == "0:0" and not detail["HostConfig"]["Privileged"]
        else:
            init = json.loads(docker("inspect", s.dc("ps", "-aq", "storage-init")))[0]
            assert init["State"]["ExitCode"] == 0 and init["State"]["FinishedAt"] <= detail["State"]["StartedAt"]
            assert init["Image"] == detail["Image"] and init["HostConfig"]["NetworkMode"] == "none"
            assert {m["Destination"] for m in init["Mounts"]} == {"/private", "/data"}
            assert detail["Config"]["User"] == "1000:1000"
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
        if single:
            if restart:
                eventually(lambda: docker("inspect", "--format", "{{.State.Health.Status}}", s.id) == "healthy")
            runtime_identity(detail["State"]["Pid"])
        docker("exec", s.id, "/layolink", "probe")
        session = s.admin("session", method="GET")
        expected = {"upgrade": "v1.3.19", "previous": "v1.3.20", "acl-upgrade": "v1.3.21"}.get(mode)
        assert session["release"] == (expected if image != IMAGE else os.environ["RELEASE_VERSION"])
        assert session["claimed"] == (not fresh)
        s.admin("status", expected=401)
        if not fresh:
            assert "一次性认领码" not in s.logs()

    def login(password):
        s.cookie = s.csrf = ""
        s.csrf = s.admin("login", {"password": password})["csrf"]
        assert "persistent-device" in {d["id"] for d in s.admin("status")["devices"]}

    def guard(reason=None):
        result = subprocess.run(["docker", "compose", "-p", PROJECT, "-f", s.file, "-f", SOURCE / "ci/single.yaml", "run",
                                 "--rm", "--no-deps", "layolink" if single else "storage-init"],
                                capture_output=True, timeout=40)
        out = result.stdout + result.stderr
        assert result.returncode != 0 and any(x.encode() in out for x in ("初始化失败", "实际目录未初始化"))
        assert "认领码".encode() not in out and b"SHA-256" not in out
        if reason:
            assert ("STORAGE " + reason).encode() in out, reason

    try:
        sudo("install", "-d", "-m", "0755", data, private)
        if single:
            denied = subprocess.run([
                "docker", "run", "--rm", "--pull=never", "--network=none", "--read-only",
                "--user=0:0", "--security-opt=no-new-privileges:true", "--cap-drop=ALL",
                "--cap-add=CHOWN", "--cap-add=SETUID", "--cap-add=SETGID",
                "-v", f"{data}:/data", "-v", f"{private}:/private", "-e", f"ADMIN_IP={gateway}",
                IMAGE, "start-storage"], capture_output=True, timeout=20)
            assert denied.returncode == 1 and "启动身份".encode() in denied.stderr
            assert not list(data.iterdir()) and not list(private.iterdir())
            print("PASS no SETPCAP: refused before directory initialization or listening")
        sudo("touch", private / ".existing")
        guard()
        assert sudo("stat", "-c", "%u:%g:%a", data) == "0:0:755"
        sudo("unlink", private / ".existing")
        if nested:
            acl_fixture(base, mode)
            parent_state = acl_fixture(base, "snapshot")
            image = os.environ["PRE_ACL_IMAGE"]
            configure()
            guard()
            assert not list(data.iterdir()) and not list(private.iterdir())
            assert parent_state == acl_fixture(base, "snapshot")
            print("PASS pinned v1.3.20 rejected empty ACL pair unchanged", mode, flush=True)
            image = os.environ["ACL_IMAGE"] if mode == "acl-upgrade" else IMAGE
            configure()
            data, private = data / ".layolink-store", private / ".layolink-store"
            vault = private / "layolink"
        start(True)
        if nested:
            acl_fixture(base, "outsider")
            assert parent_state == acl_fixture(base, "snapshot")
            print("PASS isolated child denies ACL principal, parent ACL and mode unchanged", mode, flush=True)
        for folder in (data, private, vault):
            assert sudo("stat", "-c", "%u:%g:%a", folder) == "1000:1000:700"
        # An expired first claim must be renewable via restart.
        s.dc("down")
        start(True)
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
        if mode in ("upgrade", "previous", "acl-upgrade"):
            single, image = True, IMAGE
            configure()
        start()
        assert before == digest([vault / "admin"])
        login(s.password)
        retained()
        if single:
            start(restart=True)
            login(s.password)
            print("PASS", mode, "single PID 1, all threads 1000:1000, no groups/caps, Docker health and graceful restart")
        s.cookie = s.csrf = ""
        new = secrets.token_urlsafe(27)
        s.admin("reset", {"code": claim["recovery"], "password": new})
        s.dc("down")
        start()
        s.admin("login", {"password": s.password}, expected=401)
        login(new)
        retained()
        s.verify_app(phone,latest,ipa)
        s.ensure_safe_logs(new,token,phone,plan["pass"])
        s.dc("down")
        assert device == device_digest()
        assert keys == digest(protected)
        for folder in [base / "Apps", base / "backups"]:
            assert (folder / "existing").read_text() == "kept"
        admin = vault / "admin"
        db = data / "sync.db"
        prior = digest([admin, db])
        for target in (admin, db, vault / "master"):
            sudo("mv", target, base / "held")
            guard()
            sudo("mv", base / "held", target)
        marker = sudo("find", private, "-maxdepth", "1", "-name", ".layolink-new-*")
        wrong = private / (".layolink-new-" + secrets.token_hex(16))
        sudo("mv", marker, wrong)
        guard()
        sudo("mv", wrong, marker)
        sudo("chmod", "0755", private)
        guard()
        sudo("chmod", "0700", private)
        assert keys == digest(protected) and prior == digest([admin, db])
        if nested:
            sudo("mv", private, base / "held")
            guard("PAIR_PARTIAL")
            sudo("mv", base / "held", private)
            assert parent_state == acl_fixture(base, "snapshot")
            assert keys == digest(protected) and prior == digest([admin, db])
        print("PASS", mode, "bind Compose fresh, re-claim window, independent login after rebuild, recovery reset, "
              "new login after rebuild, device and keys retained, missing/mixed/unsafe pair rejected", flush=True)
    finally:
        s.dc("down")
        sudo("chown", "-R", f"{os.getuid()}:{os.getgid()}", base)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        directory=Path(tmp)
        acl_refusals(directory)
        with bridge(directory) as (gateway,ca):
            bind_cases(directory,gateway,ca,"acl-upgrade")
