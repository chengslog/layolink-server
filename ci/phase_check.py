"""Fault injection on fresh CI-only bind mounts. One container at a time."""
from contextlib import contextmanager
import ctypes
import fcntl
import json
import os
from pathlib import Path
from types import SimpleNamespace
import re
import struct
import subprocess
import tempfile
import time

from container import docker, sudo, eventually
from managed_fixture import invoke
from managed_health import live_probe

OLD = os.environ["PREVIOUS_PHASE_IMAGE"]
CURRENT = os.environ["SIMULATED_UG_IMAGE"]
CHILD = ".layolink-store"
CAPS = {"CHOWN", "SETGID", "SETUID", "SETPCAP"}
MUTATION = 0x2 | 0x4 | 0x8 | 0x40 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800
CREATED = 0x100


class Watch:
    """Events on the two synthetic outer directories; do not count reads."""
    def __init__(self, roots):
        libc = ctypes.CDLL(None, use_errno=True)
        self.fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        assert self.fd >= 0
        self.watch = {}
        self.events = []
        for index, p in enumerate(roots):
            wd = libc.inotify_add_watch(self.fd, os.fsencode(p), MUTATION)
            assert wd >= 0 and wd not in self.watch
            self.watch[wd] = index

    def read(self):
        while True:
            try:
                buf = os.read(self.fd, 65536)
            except BlockingIOError:
                break
            pos = 0
            while pos < len(buf):
                wd, mask, _, length = struct.unpack_from("iIII", buf, pos)
                assert wd in self.watch and not mask & 0x4000  # overflow
                self.events.append((self.watch[wd], mask & MUTATION))
                pos += 16 + length
        return self.events

    def close(self):
        os.close(self.fd)


def held(p):
    fd = os.open(p, os.O_RDONLY | os.O_CLOEXEC)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return False
        except BlockingIOError:
            return True
    finally:
        os.close(fd)


def identity(pid, service):
    # This inspects only the runner's test processes while paused. Emit no
    # host IDs, process dumps, file names or per-principal information.
    sudo("python3", "-I", "-c", """
import sys
from pathlib import Path
expected=int(sys.argv[2])
tasks=list((Path('/proc')/sys.argv[1]/'task').iterdir())
assert tasks
for t in tasks:
    f=dict(s.split(':',1) for s in (t/'status').read_text().splitlines() if ':' in s)
    assert all(f[k].split()==[str(expected)]*4 for k in ('Uid','Gid'))
    assert f['NoNewPrivs'].strip()=='1'
    assert all(int(f[k],16)==0 for k in ('CapInh','CapAmb','CapBnd'))
    assert all(int(f[k],16)==(0 if expected else 0x1c1) for k in ('CapEff','CapPrm'))
    if expected: assert not f['Groups'].split()
""", str(pid), "1000" if service else "0")


def make(base, scenario):
    roots = [base / p for p in ("data", "private")]
    sudo("install", "-d", "-m", "0755", *roots)
    for p in (base / "Apps", base / "backups"):
        p.mkdir(mode=0o755)
    for name in ("root-a", "root-b", "barrier-a", "barrier-b", "barrier-post"):
        (base / "Apps" / name).touch(mode=0o644)
    if scenario == "unknown":
        invoke(base, "r10")
    else:
        invoke(base, "inactive")
        # Fixed aliases in the CI-only binary. No product setting can
        # select the injector. The runner writes exclusively to its own lab.
        values = {
            "deny-a": ("@deny", ""),
            "deny-b": ("", "@deny"),
            "deny-both": ("", "@both"),
            "preview": ("@a", "@hold-deny"),
            "kernel": ("@a", "@kernel"),
            "metadata": ("@a", "@b"),
            "swap": ("@swap", "@b"),
            "cross": ("@cross", "@b"),
            "locked": ("", ""),
        }[scenario]
        for p, v in zip(roots, values):
            if v:
                sudo("python3", "-I", "-c",
                     "import os,sys;os.setxattr(sys.argv[1],'user.lab.pseudo',sys.argv[2].encode())", p, v)
    return roots


def checked_state(cid, base):
    summary = json.loads(docker("inspect", cid))[0]
    cfg = summary["HostConfig"]
    assert cfg["ReadonlyRootfs"] and not cfg["Privileged"] and not cfg["PortBindings"]
    assert cfg["NetworkMode"] == "none" and cfg["RestartPolicy"]["Name"] in ("", "no")
    assert "no-new-privileges" in str(cfg["SecurityOpt"])
    assert {c.removeprefix("CAP_") for c in cfg["CapAdd"]} == CAPS
    assert {c.removeprefix("CAP_") for c in cfg["CapDrop"]} == {"ALL"}
    assert summary["Config"]["Healthcheck"]["Test"] == ["NONE"]
    mounts = summary["Mounts"]
    assert len(mounts) == 4 and all(m["Type"] == "bind" for m in mounts)
    assert {m["Source"]: m["Destination"] for m in mounts} == {
        str(base / n): "/" + n.lower() for n in ("data", "private", "Apps", "backups")}
    return summary["State"]


@contextmanager
def running(base, image):
    cmd = ["run", "-d", "--platform=linux/amd64", "--network=none", "--pull=never",
           "--read-only", "--no-healthcheck", "--restart=no", "--user=0:0", "--cap-drop=ALL",
           "--security-opt=no-new-privileges:true", "--pids-limit=128", "--memory=1536m",
           "--tmpfs=/tmp:mode=1777,noexec,nosuid,nodev,size=64m"]
    for cap in sorted(CAPS):
        cmd.append("--cap-add=" + cap)
    for n in ("data", "private", "Apps", "backups"):
        cmd.extend(["--mount", f"type=bind,src={base/n},dst=/{n.lower()}"])
    cmd.extend(["-e", "ADMIN_IP=10.8.9.10", image, "start-nas-managed-new"])
    cid = docker(*cmd)
    try:
        checked_state(cid, base)
        yield cid
    finally:
        # Only the ephemeral ID returned by this call. There are no volumes.
        assert re.fullmatch("[a-f0-9]{64}", cid)
        docker("rm", "-f", cid)


def stage(cid):
    result = subprocess.run(["docker", "logs", cid], capture_output=True, text=True, check=True)
    raw = result.stdout + result.stderr
    assert "SHA-256" not in raw and "认领码" not in raw and "user.lab" not in raw
    return re.findall(r"^STORAGE ([A-Z0-9_]+)$", raw, re.M)


def pause(cid, base, step):
    deadline = time.monotonic() + 20
    barrier = base / "Apps" / ("barrier-" + step)
    while not held(barrier):
        if time.monotonic() >= deadline or not checked_state(cid, base)["Running"]:
            raise AssertionError(("barrier not reached", step, stage(cid)))
        time.sleep(.05)
    return checked_state(cid, base)["Pid"]


def release(base, step):
    (base / "Apps" / ("release-" + step)).touch(mode=0o644)


def inspect_barriers(cid, base, roots, watcher, scenario):
    first_pid = None
    for step in ("a", "b"):
        root_pid = pause(cid, base, step)
        assert first_pid in (None, root_pid)
        first_pid = root_pid
        ps = docker("top", cid, "-eo", "pid,ppid").splitlines()[1:]
        tasks = [tuple(map(int, line.split())) for line in ps]
        children = [pid for pid, ppid in tasks if ppid == root_pid]
        assert len(children) == 1 and len(tasks) == 2
        identity(root_pid, False)
        identity(children[0], True)
        assert all(held(base / "Apps" / ("root-" + name)) for name in ("a", "b"))
        assert all(held(p) for p in roots)
        assert all(not list(p.iterdir()) for p in roots)
        assert not watcher.read()
        if step == "b":
            if scenario == "metadata":
                # The first side has already been examined in this preview.
                sudo("python3", "-I", "-c",
                     "import os,sys;os.setxattr(sys.argv[1],'user.lab.ver',(14).to_bytes(8,'little'))", roots[0])
            elif scenario == "kernel":
                # A real kernel denial after the descriptor was opened.
                sudo("chmod", "0700", roots[1])
        release(base, step)
    print("PHASE", scenario, "root both views; service A then B; two exclusive root locks; verified all threads; no parent mutations at either pause", flush=True)
    if scenario not in ("cross", "swap"):
        return
    permanent = pause(cid, base, "post")
    assert permanent == first_pid
    identity(permanent, True)
    assert not any(held(p) for p in roots)
    assert not any(held(base / "Apps" / ("root-" + name)) for name in ("a", "b"))
    assert [idx for idx, event in watcher.read() if event & CREATED] == [0, 1]
    for root in roots:
        assert sudo("stat", "-c", "%u:%g:%a", root / CHILD) == "1000:1000:700"
        assert not sudo("ls", "-A", root / CHILD)
    if scenario == "swap":
        child = roots[1] / CHILD
        original = sudo("stat", "-c", "%i", child)
        sudo("mv", child, base / "held")
        sudo("install", "-d", "-m", "0700", "-o", "1000", "-g", "1000", child)
        assert sudo("stat", "-c", "%i", child) != original
    release(base, "post")
    print("PHASE", scenario, "same PID after exec, service identity, both locks released, ordered kernel mkdir events before marker work", flush=True)


def exercise(tmp, legacy, scenario, code, created):
    label = "baseline" if legacy else "candidate"
    base = tmp / ("ll-acl-" + label + "-" + scenario)
    base.mkdir()
    roots = make(base, scenario)
    before = invoke(base, "tree")
    snapshot = [(p.stat().st_ctime_ns, p.stat().st_mtime_ns) for p in roots]
    locked = None
    if scenario == "locked":
        locked = os.open(roots[1], os.O_RDONLY | os.O_CLOEXEC)
        fcntl.flock(locked, fcntl.LOCK_EX | fcntl.LOCK_NB)
    watch = Watch(roots)
    try:
        with running(base, OLD if legacy else CURRENT) as cid:
            if scenario in ("preview", "kernel", "metadata", "swap", "cross"):
                inspect_barriers(cid, base, roots, watch, scenario)
            eventually(lambda: not checked_state(cid, base)["Running"], 15)
            assert checked_state(cid, base)["ExitCode"] == 1
            got = stage(cid)
            assert got == [code], (label, scenario, code, got)
        if locked is not None:
            os.close(locked)
            locked = None
        if scenario == "kernel":
            sudo("chmod", "0755", roots[1])
        assert not any(held(p) for p in roots)
        events = watch.read()
        count = sum(1 for _,e in events if e & CREATED)
        assert count == created, (label, scenario, count)
        if not created:
            assert all(not list(p.iterdir()) for p in roots)
            if scenario in ("metadata", "kernel"):
                assert events and all(e == 4 for _,e in events)
            else:
                assert before == invoke(base, "tree") and not events
                assert snapshot == [(p.stat().st_ctime_ns, p.stat().st_mtime_ns) for p in roots]
        else:
            assert all(not sudo("ls", "-A", root / CHILD) for root in roots)
        print("PHASE PASS", label, scenario, code, "directory-create-events", count, "outer-mutation-events", len(events), flush=True)
    finally:
        if locked is not None:
            os.close(locked)
        watch.close()
        sudo("chown", "-R", "--no-dereference", f"{os.getuid()}:{os.getgid()}", base)


def earlier_health(tmp):
    base = tmp / "ll-acl-health"
    base.mkdir()
    sudo("install", "-d", "-m", "0755", base / "data", base / "private")
    for name in ("Apps", "backups"):
        (base / name).mkdir(mode=0o755)
    invoke(base, "native")
    try:
        with running(base, os.environ["PREVIOUS_HEALTH_IMAGE"]) as cid:
            def ready():
                assert checked_state(cid, base)["Running"]
                return subprocess.run(["docker", "exec", cid, "/layolink", "probe-nas-managed"],
                                      capture_output=True, timeout=12).returncode == 0
            eventually(ready, 30)
            live_probe(SimpleNamespace(id=cid), base / "data" / CHILD, base / "private" / CHILD,
                       "before-live-check", previous=True)
            docker("stop","-t","35",cid)
            assert checked_state(cid, base)["ExitCode"] == 0
    finally:
        sudo("chown", "-R", "--no-dereference", f"{os.getuid()}:{os.getgid()}", base)


if __name__ == "__main__":
    assert os.uname().machine == "x86_64"
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        earlier_health(tmp)
        for old in (True, False):
            for condition, stage_code in (("unknown", "A_ATTR_UNKNOWN"), ("deny-both", "B_UG_PSEUDO"), ("locked", "B_BUSY")):
                exercise(tmp, old, condition, stage_code, 0)
            for side in ("A", "B"):
                exercise(tmp, old, "deny-" + side.lower(), side+("_UG_PSEUDO" if old else "_PRE_UG_PSEUDO"), 2 if old else 0)
        for condition, stage_code, created in (
            ("preview", "B_PRE_UG_PSEUDO", 0), ("kernel", "B_PRE_UG_PSEUDO", 0),
            ("metadata", "NAS_PRE_CHANGED", 0), ("cross", "NAS_HANDOFF_CHANGED", 2),
            ("swap", "NAS_HANDOFF_CHANGED", 3),
        ):
            exercise(tmp, False, condition, stage_code, created)
