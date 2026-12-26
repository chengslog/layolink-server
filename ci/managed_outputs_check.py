"""Disposable four-bind NAS output checks, one non-privileged server at a time."""
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import tempfile

from container import PROJECT, IMAGE, SOURCE, docker, eventually, sudo
from managed_check import ManagedStack, SIM
from managed_fixture import invoke as fixture
from managed_legacy import admin_upload


def scenario(base, network, gateway, name, apps_status, backup_status):
    base.mkdir()
    roots = [base / n for n in ("data", "private", "Apps", "backups")]
    data, private, apps, backups = roots
    owned = {"owned-apps": apps, "owned-backups": backups}.get(name)
    sudo("install", "-d", "-m", "0755", *(p for p in roots if p != owned))
    if owned:
        # Existing private service directory, intentionally not even listable by
        # the restricted startup identity. No permission changes after creation.
        sudo("install", "-d", "-m", "0700", "-o", "1000", "-g", "1000", owned)
    s = ManagedStack.__new__(ManagedStack)
    s.gateway, s.file, s.csrf, s.cookie = gateway, base / "compose.yaml", "", ""
    image = SIM if name in ("space", "quota", "ug", "service") else IMAGE
    config = (SOURCE / "compose.managed-new.yaml").read_text().replace(
        "ghcr.io/chengslog/layolink-server:latest", image).replace("pull_policy: always", "pull_policy: never")
    lock = None
    held = None
    if owned:
        assert sudo("stat", "-c", "%u:%g:%a", owned) == "1000:1000:700"
    elif name in ("hidden", "existing"):
        dest = apps if name == "hidden" else backups
        held = dest / (".hidden" if name == "hidden" else "existing")
        sudo("install", "-m", "0644", SOURCE / "go.mod", held)
        sudo("ln", "-s", "../private", dest / ".link")
        contents = sudo("sha256sum", held)
    elif name in ("ro-apps", "ro-backups"):
        target = "/apps" if name == "ro-apps" else "/backups"
        config = config.replace(":" + target + "\n", ":" + target + ":ro\n")
    elif name in ("acl", "ug", "service"):
        fixture(base, "aux-" + name)
    elif name in ("space", "quota"):
        sudo("touch", backups / ("test-" + name))
    elif name == "busy":
        lock = os.open(apps, os.O_DIRECTORY | os.O_RDONLY)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    elif name in ("wrong-parent", "link", "alias"):
        other = base / "other" / "Apps"
        sudo("install", "-d", "-m", "0755", other)
        if name == "link":
            (base / "shortcut").symlink_to(other, target_is_directory=True)
        source = {"wrong-parent": "./other/Apps", "link": "./shortcut", "alias": "./backups"}[name]
        config = config.replace("./Apps:/apps", source + ":/apps")
    else:
        raise AssertionError(name)
    s.file.write_text(config)
    before = fixture(base, "output-snapshot")
    try:
        s.dc("up", "-d", "--no-build", "--pull", "never")
        s.id, = s.dc("ps", "-aq").splitlines()
        obj = json.loads(docker("inspect", s.id))[0]
        assert not obj["HostConfig"]["Privileged"] and not obj["HostConfig"]["PortBindings"]
        assert len(obj["Mounts"]) == 4 and all(m["Type"] == "bind" for m in obj["Mounts"])
        if apps_status == "REJECT":
            eventually(lambda: docker("inspect", "--format", "{{.State.Status}}", s.id) == "exited", 15)
            assert docker("inspect", "--format", "{{.State.ExitCode}}", s.id) == "1"
            assert re.findall(r"^STORAGE ([A-Z0-9_]+)$", s.logs(), re.M) == ["NAS_MOUNTS"]
            assert "AUX " not in s.logs() and "认领码" not in s.logs()
            assert before == fixture(base, "output-snapshot")
            assert all(p.stat().st_uid == 0 and not list(p.iterdir()) for p in [*roots, other])
            print("PASS auxiliary misbinding stopped before initialization", name, flush=True)
            return
        s.ip = obj["NetworkSettings"]["Networks"][network]["IPAddress"]
        def ready():
            log = s.logs()
            codes = re.findall(r"^STORAGE ([A-Z0-9_]+)$", log, re.M)
            assert not codes, (name, codes)
            return re.search(r"SHA-256 ([0-9A-F]{64})", log)
        s.fp = eventually(ready, 20).group(1)
        logs = s.logs()
        statuses = dict(re.findall(r"^AUX (APPS|BACKUPS) ([A-Z0-9_]+)$", logs, re.M))
        expected = {"APPS": apps_status, "BACKUPS": backup_status}
        assert statuses == {k: v for k, v in expected.items() if v != "UNCHANGED"}, (name, statuses)
        assert all(x not in logs for x in ("not-exported", "user.lab", "LAB_FORBIDDEN", str(base)))
        assert before == fixture(base, "output-snapshot")
        for p, code in ((apps, apps_status), (backups, backup_status)):
            assert p.stat().st_uid == (1000 if code in ("OWNER_READY", "UNCHANGED") else 0)
        assert "AUX " not in docker("exec", s.id, "/layolink", "probe-nas-managed")
        claim = re.search(r"一次性认领码 ([0-9A-F]{24})", logs).group(1)
        s.csrf = s.admin("claim", {"code": claim, "password": secrets.token_urlsafe(28)})["csrf"]
        if apps_status in ("OWNER_READY", "UNCHANGED"):
            admin_upload(s, 201)
            assert len(s.admin("status")["apps"]["versions"]) == 1
        else:
            reason = "readonly" if apps_status == "READONLY" else "denied"
            admin_upload(s, 503, {"error": "apps_write", "failure": {"step": "stage", "reason": reason}})
            assert not s.admin("status")["apps"]["versions"]
        plan = {"operation": "save", "revision": 0, "at": "03:00", "keep": 2, "pass": secrets.token_urlsafe(28)}
        if backup_status not in ("OWNER_READY", "OWNER_KEPT", "UNCHANGED"):
            reason = "readonly" if backup_status == "READONLY" else "denied"
            assert s.admin("schedule", plan, expected=422) == {
                "error": "schedule_write", "failure": {"step": "probe_create", "reason": reason}}
        elif owned or name in ("hidden", "acl"):
            s.admin("schedule", plan)
            def complete():
                status = s.admin("status")["schedule"]
                return not status["running"] and not status["queued"] and not status["issue"] and status.get("file")
            path = backups / eventually(complete)
            assert sudo("head", "-c", "21", path) == "age-encryption.org/v1"
        if held:
            assert contents == sudo("sha256sum", held)
            assert (held.parent / ".link").readlink() == Path("../private")
        assert before == fixture(base, "output-snapshot")
        assert "AUX " not in docker("exec", s.id, "/layolink", "probe-nas-managed")
        print("PASS auxiliary single-service bind", name, apps_status, backup_status,
              "SIMULATED transport/errno" if image == SIM else "native", flush=True)
    finally:
        if lock is not None:
            os.close(lock)
        s.dc("down")
        # Only the disposable CI workspace, after every preservation assertion.
        sudo("chown", "-R", "--no-dereference", f"{os.getuid()}:{os.getgid()}", base)


if __name__ == "__main__":
    assert os.environ.get("GITHUB_ACTIONS") == "true" and os.uname().machine == "x86_64"
    assert not os.environ.get("GH_TOKEN") and not os.environ.get("DOCKER_CONFIG") and SIM
    network = PROJECT + "-outputs"
    docker("network", "create", "--internal", "--ipv6", network)
    try:
        net = json.loads(docker("network", "inspect", network))[0]
        assert net["Internal"]
        gateway = next(x["Gateway"] for x in net["IPAM"]["Config"] if ":" not in x["Subnet"])
        os.environ.update(FIXTURE_NETWORK=network, FIXTURE_IP=gateway)
        with tempfile.TemporaryDirectory(prefix="managed-optional-") as tmp:
            for name, apps, backups in (
                ("wrong-parent", "REJECT", None), ("link", "REJECT", None), ("alias", "REJECT", None),
                ("owned-apps", "UNCHANGED", "OWNER_READY"), ("owned-backups", "OWNER_READY", "UNCHANGED"),
                ("hidden", "NONEMPTY_KEPT", "OWNER_READY"), ("existing", "OWNER_READY", "NONEMPTY_KEPT"),
                ("ro-apps", "READONLY", "OWNER_READY"), ("ro-backups", "OWNER_READY", "READONLY"),
                ("acl", "ACL_REVIEW", "OWNER_KEPT"), ("busy", "BUSY", "OWNER_READY"),
                ("ug", "ACL_REVIEW", "ACL_REVIEW"), ("service", "ACL_REVIEW", "OWNER_READY"),
                ("space", "SPACE", "NONEMPTY_KEPT"), ("quota", "RESTORED_QUOTA", "NONEMPTY_KEPT"),
            ):
                scenario(Path(tmp) / ("ll-acl-aux-" + name), network, gateway, name, apps, backups)
    finally:
        docker("network", "rm", network)
