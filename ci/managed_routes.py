"""Shared HTTPS route lifecycle on disposable binds, no DNS or external connections."""
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile

from container import Stack, SOURCE, PROJECT, IMAGE, bridge, docker, sudo, eventually
from managed_legacy import PREVIOUS, verify_previous, admin_upload


OLD = "ghcr.io/chengslog/layolink-server@sha256:d073a4d61f050063c48a17f39616f3ccc773b877204696e19d0a626518213891"


class RouteStack(Stack):
    def dc(self, *args):
        return docker("compose", "-p", PROJECT, "-f", self.file, "-f", self.override, *args)

    def configure(self, image, fresh=False, independent=False):
        source = "compose.managed-new.yaml" if fresh else "compose.managed.yaml"
        text = (SOURCE / source).read_text()
        overlay = (SOURCE / "ci/managed-single.yaml").read_text()
        # Keep both output roots empty. This public synthetic CA is neither
        # a key nor an extra bind and never enters the private vault.
        overlay = overlay.replace("/apps/fixture.crt", "/data/.layolink-store/lab-ca.pem")
        if not independent:
            text = "".join(line for line in text.splitlines(True)
                           if "WEBDAV_" not in line and "18445:8445" not in line)
            overlay = "".join(line for line in overlay.splitlines(True) if "WEBDAV_" not in line)
        self.file.write_text(text.replace("ghcr.io/chengslog/layolink-server:latest", image)
                             .replace("pull_policy: always", "pull_policy: never"))
        self.override.write_text(overlay)
        original = json.loads(docker("compose", "-p", PROJECT, "-f", self.file, "config", "--format", "json"))
        spec = original["services"]["layolink"]
        assert set(original["services"]) == {"layolink"} and not original.get("volumes")
        assert {p["target"] for p in spec["ports"]} == ({8443, 18444, 8445} if independent else {8443, 18444})
        assert all(bool(v.get("bind", {}).get("create_host_path")) == fresh for v in spec["volumes"])
        merged = json.loads(self.dc("config", "--format", "json"))["services"]["layolink"]
        assert all((k in merged["environment"]) == independent for k in ("WEBDAV_PORT", "WEBDAV_NAS_PORT"))
        assert not merged.get("ports") and merged["command"] == ["start-nas-managed-new" if fresh else "start-nas-managed"]

    def launch(self, image, fresh=False, independent=False, failure=None):
        self.configure(image, fresh, independent)
        self.cookie = self.csrf = ""
        self.dc("up", "-d", "--no-build", "--pull", "never", "--force-recreate")
        self.id, = self.dc("ps", "-aq").splitlines()
        d, = json.loads(docker("inspect", self.id))
        assert d["Image"] == docker("image", "inspect", "--format", "{{.Id}}", image)
        assert not d["HostConfig"]["Privileged"] and d["HostConfig"]["ReadonlyRootfs"]
        assert not d["HostConfig"]["PortBindings"] and d["HostConfig"]["RestartPolicy"]["Name"] == "no"
        assert len(d["Mounts"]) == 4 and all(m["Type"] == "bind" for m in d["Mounts"])
        assert {m["Destination"]: m["Source"] for m in d["Mounts"]} == {
            "/" + p.lower(): str(self.tmp / p) for p in ("data", "private", "Apps", "backups")}
        if failure:
            eventually(lambda: docker("inspect", "--format", "{{.State.Status}}", self.id) == "exited", 20)
            assert docker("inspect", "--format", "{{.State.ExitCode}}", self.id) == "1"
            raw = subprocess.check_output(["docker", "logs", self.id], stderr=subprocess.STDOUT, text=True)
            stages = re.findall(r"^(?:AUX (?:APPS|BACKUPS) [A-Z_]+|STORAGE [A-Z_0-9]+)$", raw, re.M)
            assert stages == failure, stages
            assert "一次性认领码" not in raw and "SHA-256 " not in raw
            print("PASS refused before listening", "with legacy port" if independent else "shared only", *stages, "exit=1", flush=True)
            self.dc("down")
            return
        net, = d["NetworkSettings"]["Networks"].values()
        self.ip, self.ip6 = net["IPAddress"], net["GlobalIPv6Address"]
        def started():
            status = re.search(r"^STORAGE [A-Z_0-9]+$", self.logs(), re.M)
            if status:
                raise AssertionError(status.group())
            return re.search(r"SHA-256 ([0-9A-F]{64})", self.logs())
        fp = eventually(started, 25).group(1)
        assert not self.fp or self.fp == fp
        self.fp = fp
        eventually(lambda: docker("inspect", "--format", "{{.State.Health.Status}}", self.id) == "healthy")
        info = self.admin("session", method="GET")
        assert info["release"] == ("v1.3.23" if image == PREVIOUS else os.environ["RELEASE_VERSION"])
        assert info["claimed"] == (not fresh)
        status = sudo("cat", f"/proc/{d['State']['Pid']}/status")
        fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
        assert all(fields[k].split() == ["1000"]*4 for k in ("Uid", "Gid"))
        assert all(int(fields[k], 16) == 0 for k in ("CapEff", "CapPrm", "CapBnd", "CapAmb", "CapInh"))
        assert fields["NoNewPrivs"].strip() == "1" and not fields["Groups"].split()
        if not fresh:
            assert "一次性认领码" not in self.logs()
            self.admin("status", expected=401)
            self.csrf = self.admin("login", {"password": self.password})["csrf"]

    def stop(self):
        self.dc("stop", "layolink")
        state = json.loads(docker("inspect", self.id))[0]["State"]
        assert state["Status"] == "exited" and state["ExitCode"] == 0 and not state["OOMKilled"]
        self.dc("down")

    def action(self, op, **fields):
        rules = self.admin("status")["services"]
        assert not rules["broken"]
        return self.admin("services", {"operation": op, "revision": rules["revision"], **fields})

    def ready(self, label):
        rule, = [r for r in self.admin("status")["services"]["rules"] if r["spec"]["domain"] == label + ".example.test"]
        return rule["ready"] and not rule["certificate"]["busy"] and rule["certificate"]["stage"] != "等待检查"

    def add(self, label):
        p = self.action("inspect", name="test", subdomain=label, kind="webdav", scheme="https", ip=self.gateway, port=5006)
        assert p["dns"] == "add" and p["public"] == label + ".example.test:18443"
        assert self.action("apply", ticket=p["ticket"], confirmed=True)["ok"]
        eventually(lambda: self.ready(label), 90)

    def shared(self, label, method="GET", payload=None):
        name = label + ".example.test"
        c = http.client.HTTPConnection(self.ip6, 8443)
        ctx = ssl.create_default_context(cafile=str(self.root))
        with socket.create_connection((self.ip6, 8443), timeout=8) as sock:
            c.sock = ctx.wrap_socket(sock, server_hostname=name)
            try:
                serial = hashlib.sha256(c.sock.getpeercert(True)).digest()
                c.request(method, "/fixture.txt", payload, {"Host": name + ":18443",
                          "Authorization": "Basic " + base64.b64encode(b"client:fixture-only").decode()})
                r = c.getresponse()
                assert r.status == (201 if method == "PUT" else 200), (method, r.status)
                assert not r.getheader("Set-Cookie")
                if method == "GET":
                    assert r.read() == b"isolated"
                return serial
            finally:
                c.close()


def reproduce(tmp, gateway, ca, baseline):
    s = RouteStack.__new__(RouteStack)
    s.tmp = tmp / "four"
    s.tmp.mkdir()
    s.gateway, s.root, s.file, s.override = gateway, ca, s.tmp / "compose.yaml", s.tmp / "override.yaml"
    s.password, s.fp = secrets.token_urlsafe(32), ""
    data, private, apps, backups = [s.tmp / name for name in ("data", "private", "Apps", "backups")]
    assert all(not p.exists() for p in (data, private, apps, backups))
    data, vault = data / ".layolink-store", private / ".layolink-store/layolink"
    (tmp / "mode").write_text("normal")
    try:
        s.launch(PREVIOUS, fresh=True, independent=True)
        assert all(sudo("stat", "-c", "%u:%g:%a", p) == "0:0:755" and not list(p.iterdir()) for p in (apps, backups))
        sudo("install", "-m", "0600", "-o", "1000", "-g", "1000", ca, data / "lab-ca.pem")
        code = re.search(r"一次性认领码 ([0-9A-F]{24})", s.logs()).group(1)
        s.csrf = s.admin("claim", {"code": code, "password": s.password})["csrf"]
        phone = s.admin("register", {"id": "persistent-device", "role": "editor"})["token"]
        token = s.admin("register", {"id": "fixture-writer", "role": "writer"})["token"]
        cfg = {"domain": "sync.example.test", "zone": "example.test", "wait": 30,
               "access": "fake-id-12345", "secret": "dummy-password-3456", "accepted": True}
        s.admin("configure", cfg)
        eventually(lambda: s.admin("status")["certificate"]["stage"] == "证书已加载", 90)
        with s.connect() as sock:
            sync = hashlib.sha256(sock.getpeercert(True)).digest()
        print("PASS v1.3.23 short binds, real claim and sync TLS via isolated CA and DNS", flush=True)
        if not baseline:
            (tmp / "mode").write_text("short")
        s.add("dav")
        (tmp / "mode").write_text("normal")
        original = s.shared("dav", "PUT", b"isolated")
        assert s.shared("dav") == original
        print("PASS admin inspect/apply, shared SNI WebDAV PUT/GET; no dedicated relay configured", flush=True)
        s.stop()
        stable = [vault / n for n in ("master", "admin", "console", "console.crt", "volumes", "forwarding", "account", "current")]
        service = vault / ("service-" + hashlib.sha256(b"dav.example.test").hexdigest())
        stable += [data / ".layolink-volume", service / "current", service / "schedule"]
        saved = sudo("sha256sum", *stable)
        before = sudo("sha256sum", data / "sync.db")
        for image, independent in ((PREVIOUS, False), (OLD, True), (OLD, False)):
            failure = [] if image == PREVIOUS else ["AUX APPS PAIR_REVIEW", "AUX BACKUPS PAIR_REVIEW"]
            s.launch(image, independent=independent, failure=failure + ["STORAGE B_TREE"])
            assert all(sudo("stat", "-c", "%u:%g:%a", p) == "0:0:755" and not list(p.iterdir()) for p in (apps, backups))
            assert saved == sudo("sha256sum", *stable) and before == sudo("sha256sum", data / "sync.db")
        print("PASS original exit=0, then v1.3.23 and v1.3.24 refusal; retained DB, account, pair, credentials and output roots", flush=True)
        assert baseline
    finally:
        s.dc("down")
        sudo("chown", "-R", "--no-dereference", f"{os.getuid()}:{os.getgid()}", s.tmp)


if __name__ == "__main__":
    verify_previous()
    prev, = json.loads(docker("image", "inspect", OLD))
    assert OLD in prev["RepoDigests"] and prev["Os"] == "linux" and prev["Architecture"] == "amd64"
    assert prev["Config"]["Labels"]["org.opencontainers.image.revision"] == "d15cb33905af22a1a28013987dbc50a1cfdb89fb"
    assert prev["Config"]["Labels"]["org.opencontainers.image.version"] == "v1.3.24"
    print("PASS pinned v1.3.24 linux/amd64 OCI revision and digest", OLD, flush=True)
    baseline = sys.argv[1:] == ["--baseline"]
    with tempfile.TemporaryDirectory(prefix="forward-") as work:
        with bridge(Path(work), routes="baseline" if baseline else "upgrade") as (gateway, root):
            reproduce(Path(work), gateway, root, baseline)
