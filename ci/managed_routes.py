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
from managed_legacy import PREVIOUS, verify_previous, admin_upload, sync_fixture, verify_backup
from managed_route_guards import guards, live_changes, metadata_only, probe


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
            assert all(k not in raw for k in ("一次性认领码", "SHA-256 ", "LAB_FORBIDDEN", "user.lab.", "PRIVATE KEY", "dav.example.test", "not-readable-by-service", str(self.tmp)))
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
        expect = {PREVIOUS: "v1.3.23", OLD: "v1.3.24", os.getenv("PRE_FEEDS_IMAGE"): "v1.3.25", os.getenv("PRE_AUTO_IMAGE"): "v1.3.26",
                  os.getenv("PRE_DASHBOARD_IMAGE"): "v1.3.28", os.getenv("PRE_REMOTE_35"): "v1.3.35",
                  os.getenv("PRE_REMOTE_37"): "v1.3.37"}.get(image, os.environ.get("RELEASE_VERSION"))
        assert info["release"] == expect
        assert info["claimed"] == (not fresh)
        if image == IMAGE:
            assert info["version"] == os.environ["GITHUB_SHA"]
            assert self.admin("health", method="GET") == {"ok": True}
            for path, marker in (("/", b"/app.js"), ("/app.js", b"layolink/publish-ipa/v1/")):
                conn = http.client.HTTPConnection(self.ip)
                try:
                    conn.sock = self.connect(admin=True)
                    conn.request("GET", path, headers={"Host": f"{self.gateway}:18444"})
                    response = conn.getresponse()
                    assert response.status == 200 and marker in response.read()
                finally:
                    conn.close()
            print("PASS running image release, revision, management page, GitHub sources and health", flush=True)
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

    def add(self, label, check_pending=False):
        p = self.action("inspect", name="test", subdomain=label, kind="webdav", scheme="https", ip=self.gateway, port=5006)
        assert p["dns"] == "add" and p["public"] == label + ".example.test:18443"
        assert self.action("apply", ticket=p["ticket"], confirmed=True)["ok"]
        if check_pending:
            eventually(lambda: any(r["spec"]["domain"] == label + ".example.test" and
                                   r["certificate"]["stage"] == "等待 DNS 传播"
                                   for r in self.admin("status")["services"]["rules"]), 20)
            probe(self, True)
        eventually(lambda: self.ready(label), 90)

    def management(self, enabled):
        name = "console.example.test"
        context = ssl.create_default_context(cafile=str(self.root))
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        with socket.create_connection((self.ip6, 8443), timeout=8) as raw:
            try:
                sock = context.wrap_socket(raw, server_hostname=name)
            except ssl.SSLError as error:
                assert not enabled and not isinstance(error, ssl.SSLCertVerificationError)
                return
            with sock:
                assert enabled and sock.version() == "TLSv1.3"
                serial = hashlib.sha256(sock.getpeercert(True)).digest()
                client = http.client.HTTPConnection(self.ip6, 8443)
                client.sock = sock
                client.request("GET", "/api/session", headers={"Host": name + ":18443"})
                response = client.getresponse()
                assert response.status == 200 and not response.getheader("Set-Cookie")
                result = json.loads(response.read())
                assert result["remote"] and not result["csrf"] and "claimUntil" not in result
                return serial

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


def route_stack(tmp, gateway, ca):
    s = RouteStack.__new__(RouteStack)
    s.tmp = tmp / "four"
    s.tmp.mkdir()
    s.gateway, s.root, s.file, s.override = gateway, ca, s.tmp / "compose.yaml", s.tmp / "override.yaml"
    s.password, s.fp = secrets.token_urlsafe(32), ""
    return s


def reproduce(tmp, gateway, ca, baseline, ready_outputs):
    s = route_stack(tmp, gateway, ca)
    data, private, apps, backups = [s.tmp / name for name in ("data", "private", "Apps", "backups")]
    assert all(not p.exists() for p in (data, private, apps, backups))
    data, vault = data / ".layolink-store", private / ".layolink-store/layolink"
    (tmp / "mode").write_text("normal")
    try:
        s.launch(OLD if ready_outputs else PREVIOUS, fresh=True, independent=not ready_outputs)
        expected_owner = "1000:0:755" if ready_outputs else "0:0:755"
        assert all(sudo("stat", "-c", "%u:%g:%a", p) == expected_owner and not list(p.iterdir()) for p in (apps, backups))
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
        print("PASS", "v1.3.24" if ready_outputs else "v1.3.23", "short binds, real claim and sync TLS via isolated CA and DNS", flush=True)
        epoch, packet = sync_fixture(s, phone, token)
        if not baseline:
            # Issue the original route certificate in its renewal window.
            # This still must not trigger a replacement on ordinary reopen.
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
        if ready_outputs:
            s.launch(OLD, failure=["STORAGE B_TREE"])
            assert before == sudo("sha256sum", data / "sync.db")
            s.launch(IMAGE)
            assert "AUX " not in s.logs() and saved == sudo("sha256sum", *stable)
            assert s.shared("dav") == original and s.rpc("init", phone)["view"]["packet"] == packet
            s.stop()
            print("PASS v1.3.24 created route, already-writable outputs, B_TREE alone, successful same-directory upgrade", flush=True)
            return
        for image, independent in ((PREVIOUS, False), (OLD, True), (OLD, False)):
            failure = [] if image == PREVIOUS else ["AUX APPS PAIR_REVIEW", "AUX BACKUPS PAIR_REVIEW"]
            s.launch(image, independent=independent, failure=failure + ["STORAGE B_TREE"])
            assert all(sudo("stat", "-c", "%u:%g:%a", p) == "0:0:755" and not list(p.iterdir()) for p in (apps, backups))
            assert saved == sudo("sha256sum", *stable) and before == sudo("sha256sum", data / "sync.db")
        print("PASS original exit=0, then v1.3.23 and v1.3.24 refusal; retained DB, account, pair, credentials and output roots", flush=True)
        if baseline:
            return
        guards(s, data, service, stable)
        protected = stable[:-2]
        before = sudo("sha256sum", *protected)
        s.launch(IMAGE)
        for p, label in ((apps, "APPS"), (backups, "BACKUPS")):
            assert sudo("stat", "-c", "%u:%g:%a", p) == "1000:0:755" and not list(p.iterdir())
            assert "AUX " + label + " OWNER_READY" in s.logs()
        assert saved == sudo("sha256sum", *stable) and s.shared("dav") == original
        assert s.admin("status")["services"]["rules"][0]["ready"]
        metadata_only(s, [vault / "master", vault / "admin", vault / "forwarding", vault / "account",
                          vault / "current", service / "current", service / "schedule"])
        print("PASS shared HTTPS upgrade, original password, pair, route certificate, settings and keys unchanged; both outputs ready", flush=True)

        def retained():
            with s.connect() as sock:
                assert hashlib.sha256(sock.getpeercert(True)).digest() == sync
            assert s.rpc("init", phone)["view"]["packet"] == packet and s.rpc("init", token)["epoch"] == epoch
            assert {d["id"] for d in s.admin("status")["devices"]} == {"persistent-device", "fixture-writer"}
            assert sudo("sha256sum", *protected) == before
            assert not s.admin("status")["services"]["broken"]
            assert "PAIR_REVIEW" not in s.logs()
        retained()
        release, ipa = admin_upload(s, 201)
        latest = s.send("/api/apps/layolink/latest", "GET", {}, 200, token=phone)
        assert latest["build"] == 1 and latest["downloadURL"].endswith(release["downloadURL"])
        s.verify_app(phone, latest, ipa, rotate=False)
        plan = {"operation": "save", "revision": 0, "at": "03:00", "keep": 2, "pass": secrets.token_urlsafe(28)}
        s.admin("schedule", plan)

        def completed():
            sc = s.admin("status")["schedule"]
            return not sc["running"] and not sc["queued"] and not sc["issue"] and sc.get("file")
        name = eventually(completed)
        backup = backups / name
        assert sudo("stat", "-c", "%u:%g:%a", backup) == "1000:1000:600"
        encrypted = sudo("sha256sum", backup)
        verify_backup(backup, plan, "routes")
        s.stop()
        if os.getenv("PRE_FEEDS_IMAGE"):
            s.launch(os.environ["PRE_FEEDS_IMAGE"])
            retained()
            s.verify_app(phone, latest, ipa, rotate=False)
            assert sudo("sha256sum", backup) == encrypted and completed() == name
            s.stop()
            print("PASS claimed v1.3.25 login, sync, App and backup before upgrade", flush=True)
        if os.getenv("PRE_AUTO_IMAGE"):
            s.launch(os.environ["PRE_AUTO_IMAGE"])
            retained()
            s.admin("github", dict(operation="save", repo="example/legacy", workflow="99", branch="demo",
                                   artifact="Example", credential="github_" + "pat_" + secrets.token_hex(35)))
            s.stop()
        if os.getenv("PRE_DASHBOARD_IMAGE"):
            s.launch(os.environ["PRE_DASHBOARD_IMAGE"])
            retained()
            # Disabled synthetic sources never contact GitHub.
            secret = "github_" + "pat_" + secrets.token_hex(35)
            s.admin("github", dict(operation="save", repo="example/automatic", workflow="77",
                                   auto="on", repoID="301", actorID="42", credential=secret))
            automatic, = [f for f in s.admin("status")["apps"]["feeds"]["sources"] if f["Auto"]]
            s.stop()
        for patch in ("35", "37"):
            s.launch(os.environ["PRE_REMOTE_" + patch])
            retained()
            assert "remote" not in s.admin("status") and s.shared("dav") == original
            s.management(False)
            s.stop()
            s.launch(IMAGE)
            retained()
            assert not s.admin("status")["remote"]["enabled"] and s.shared("dav") == original
            s.management(False)
            s.stop()
            print("PASS direct upgrade from v1.3." + patch + ", LAN access, sync, WebDAV and remote off", flush=True)
        s.launch(IMAGE)
        retained()
        if os.getenv("PRE_DASHBOARD_IMAGE"):
            catalog = s.admin("status")["apps"]
            assert catalog["packageReady"] and catalog["versions"][0]["buildVersion"] == "1"
            src, = [f for f in catalog["feeds"]["sources"] if f["Auto"]]
            assert not src["Enabled"] and src["ID"] == automatic["ID"]
            assert (src["Repo"], src["Workflow"], src["RepoID"], src["ActorID"]) == ("example/automatic", "77", "301", "42")
            assert secret not in json.dumps(catalog) and secret not in s.logs()
            s.admin("github", dict(operation="delete", id=src["ID"]))
            print("PASS v1.3.28 upgrade kept automatic source identity, disabled state and historical IPA", flush=True)
        if os.getenv("PRE_AUTO_IMAGE"):
            old, = s.admin("status")["apps"]["feeds"]["sources"]
            assert old["Repo"] == "example/legacy" and not old["Auto"] and not old["Enabled"]
            assert old["Branch"] == "demo" and old["Workflow"] == "99"
            s.admin("github", dict(operation="delete", id=old["ID"]))
            print("PASS v1.3.26 source stays in manual mode after upgrade", flush=True)
        assert saved == sudo("sha256sum", *stable) and s.shared("dav") == original
        assert sudo("sha256sum", backup) == encrypted and completed() == name
        s.verify_app(phone, latest, ipa, rotate=False)
        print("PASS shared HTTPS second rebuild, sync snapshot and devices, login, App, age archive and both TLS identities retained", flush=True)
        credential = "github_" + "pat_" + secrets.token_hex(35)
        s.admin("github", dict(operation="save", repo="example/mobile", workflow="123", branch="test",
                               artifact="Demo", credential=credential))
        s.stop()
        s.launch(IMAGE)
        retained()
        src, = s.admin("status")["apps"]["feeds"]["sources"]
        assert not src["Enabled"] and src["Repo"] == "example/mobile"
        assert credential not in json.dumps(src) and credential not in s.logs()
        s.admin("github", dict(operation="delete", id=src["ID"]))
        assert not s.admin("status")["apps"]["feeds"]["sources"]
        assert sudo("sha256sum", backup) == encrypted and completed() == name
        assert s.shared("dav") == original
        s.verify_app(phone, latest, ipa, rotate=False)
        print("PASS four-bind rebuild retained disabled source, app, backup, route, login and devices", flush=True)
        # Only a new issuance may replace current and write previous.
        assert s.action("renew", domain="dav.example.test")["ok"]
        eventually(lambda: s.ready("dav") and s.shared("dav") != original, 90)
        renewed = s.shared("dav")
        assert renewed != original
        assert all(sudo("stat", "-c", "%u:%g:%a:%h", service / k) == "1000:1000:600:1"
                   for k in ("current", "previous", "schedule"))
        print("PASS actual service journal renewal with new leaf, previous, encrypted schedule and TXT cleanup", flush=True)
        # Simulate a failed TXT cleanup after issuance. A disabled
        # route must recover exactly its own journal on the next boot.
        (tmp / "mode").write_text("delete")
        s.add("archive", check_pending=True)
        (tmp / "mode").write_text("normal")
        other = s.shared("archive")
        assert other != renewed and s.shared("dav") == renewed
        archive = vault / ("service-" + hashlib.sha256(b"archive.example.test").hexdigest())
        logs = [service / n for n in ("current", "previous", "schedule")] + [archive / n for n in ("current", "schedule")]
        prior = sudo("sha256sum", *logs)
        assert s.action("disable", domain="archive.example.test", confirmed=True)["ok"]
        s.stop()
        s.launch(IMAGE)
        assert len(s.admin("status")["services"]["rules"]) == 2 and not s.ready("archive")
        assert s.shared("dav") == renewed and sudo("sha256sum", *logs) == prior

        def disabled():
            item, = [r for r in s.admin("status")["services"]["rules"] if not r["spec"]["enabled"]]
            return item
        assert disabled()["cleanup"]
        assert s.action("renew", domain="archive.example.test")["ok"]
        eventually(lambda: not disabled()["cleanup"] and not disabled()["certificate"]["busy"], 20)
        sealed = sudo("sha256sum", *logs)
        print("PASS managed route pending TXT remained healthy, reopened disabled, retried only the pending cleanup", flush=True)
        try:
            s.shared("archive")
        except ssl.SSLError:
            pass
        else:
            raise AssertionError("disabled SNI served")
        assert s.action("remove", domain="archive.example.test", confirmed=True)["ok"]
        s.stop()
        s.launch(IMAGE)
        assert len(s.admin("status")["services"]["rules"]) == 1 and s.shared("dav") == renewed
        assert sudo("sha256sum", *logs) == sealed
        s.verify_app(phone, latest, ipa, rotate=False)
        assert sudo("sha256sum", backup) == encrypted and completed() == name
        s.ensure_safe_logs(phone, token, plan["pass"])
        try:
            s.shared("archive")
        except ssl.SSLError:
            pass
        else:
            raise AssertionError("removed SNI served")
        print("PASS managed route multiple domains, disabled SNI denied, deleted rule retained its encrypted orphan without serving it", flush=True)
        live_changes(s, service)
        s.stop()
        assert sudo("sha256sum", *logs) == sealed
        if sim := os.environ.get("SIMULATED_UG_IMAGE"):
            s.launch(sim)
            assert s.shared("dav") == renewed
            probe(s, True)
            before = sudo("sha256sum", service / "schedule")
            assert s.action("renew", domain="dav.example.test")["ok"]
            eventually(lambda: s.ready("dav") and sudo("sha256sum", service / "schedule") != before)
            assert s.shared("dav") == renewed
            probe(s, True)
            output = s.logs()
            assert "LAB_FORBIDDEN" not in output and "LAB_CALL SAVE ACCESS" in output
            assert all("LAB_CALL " + stage in output for stage in ("START", "REOPEN", "SERVICE", "SAVE"))
            print("PASS managed route synthetic provider, live service, probe and real renewal schedule update, inheritance/default/archive calls=0", flush=True)
            s.stop()
        s.launch(IMAGE)
        probe(s, True)
        assert s.shared("dav") == renewed and s.rpc("init", phone)["view"]["packet"] == packet
        assert sudo("sha256sum", backup) == encrypted
        book = vault / "forwarding"
        held = s.tmp / "book"
        sudo("mv", book, held)
        try:
            sudo("cp", "-a", held, book)
            probe(s, False)
            sudo("mv", book, s.tmp / "copy-book")
        finally:
            sudo("mv", held, book)
        s.stop()
        s.launch(IMAGE)
        assert s.shared("dav") == renewed
        assert not s.admin("status")["remote"]["enabled"]
        s.management(False)
        approval = s.admin("remote", dict(operation="preview", subdomain="console", password=s.password))
        assert approval["dns"] == "add" and approval["public"] == "console.example.test:18443"
        s.management(False)
        assert s.admin("remote", dict(operation="enable", ticket=approval["ticket"], confirmed=True))["ok"]
        eventually(lambda: s.admin("status")["remote"]["ready"], 90)
        remote_leaf = s.management(True)
        assert s.shared("dav") == renewed and s.rpc("init", phone)["view"]["packet"] == packet
        assert len(s.admin("status")["services"]["rules"]) == 1
        s.stop()
        s.launch(IMAGE)
        assert s.management(True) == remote_leaf
        assert s.admin("remote", dict(operation="disable", confirmed=True))["ok"]
        s.management(False)
        s.stop()
        # The previous server ignores the extra encrypted metadata. Exercise
        # it without editing credentials or service rules, then reopen.
        s.launch(os.environ["PRE_REMOTE_37"])
        assert "remote" not in s.admin("status")
        s.management(False)
        assert s.shared("dav") == renewed and s.rpc("init", phone)["view"]["packet"] == packet
        assert sudo("sha256sum", backup) == encrypted
        s.stop()
        s.launch(IMAGE)
        s.management(False)
        remote = s.admin("status")["remote"]
        assert not remote["enabled"] and remote["domain"] == "console.example.test" and not remote["devices"]
        print("PASS disabled rollback through v1.3.37 and re-upgrade with retained bindings inactive", flush=True)
        assert s.shared("dav") == renewed and sudo("sha256sum", backup) == encrypted
        probe(s, True)
        print("PASS opt-in remote TLS on managed volumes, separate route and session, reopen, disable and no reactivation", flush=True)
        s.stop()
        print("PASS shared HTTPS final native reopen after restored fixture and renewal, independent password accepted", flush=True)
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
    assert sys.argv[1:] in ([], ["--baseline"], ["--ready-outputs"])
    baseline = bool(sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix="forward-") as work:
        with bridge(Path(work), routes="baseline" if baseline else "upgrade") as (gateway, root):
            reproduce(Path(work), gateway, root, baseline, sys.argv[1:] == ["--ready-outputs"])
