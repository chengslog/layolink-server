"""Isolated runner only. Never print fixture names, raw logs, or Docker errors."""
import ctypes
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile


def run(*cmd, ok=True):
    r = subprocess.run(cmd, capture_output=True, timeout=40)
    if ok and r.returncode:
        raise RuntimeError("subprocess failed")
    return r.stdout.decode().strip()


def sudo(*args):
    return run("sudo", "-n", *args)


def validate():
    assert os.environ["GITHUB_ACTIONS"] == "true" and "GH_TOKEN" not in os.environ
    image = sys.argv[1]
    source = Path(__file__).resolve().parent
    config = json.loads(run("docker", "image", "inspect", image))[0]
    assert config["Os"] == "linux" and config["Architecture"] == "amd64"
    assert config["Config"]["Entrypoint"] == ["/check"]
    assert all(not config["Config"].get(k) for k in ("Volumes", "ExposedPorts", "Healthcheck"))
    root = Path(tempfile.mkdtemp(dir=os.environ["RUNNER_TEMP"]))
    data, private = root / "data", root / "private"
    project = "readonly-" + secrets.token_hex(6)
    poison = "SYNTHETIC_" + secrets.token_hex(16)
    marker = ".layolink-new-" + secrets.token_hex(16)
    # A root-owned sentinel stays readable so that inotify detects even a
    # non-mutating content open. Only the test harness sees the fixture.
    sentinel = root / poison
    sentinel.write_text(poison)
    sentinel.chmod(0o644)
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
    assert fd >= 0
    def watch(p, mask):
        assert libc.inotify_add_watch(fd, os.fsencode(p), mask) >= 0
    watch(sentinel, 0x00000fff)

    def unchanged():
        try:
            return not os.read(fd, 65536)
        except BlockingIOError:
            return True

    def snap():
        return sudo("python3", "-I", "-c", """
import os,sys,stat,hashlib
h=hashlib.sha256()
def visit(p):
    s=os.lstat(p)
    h.update(repr((p,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_atime_ns)).encode())
    if stat.S_ISDIR(s.st_mode):
        fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_DIRECTORY|os.O_NOATIME)
        for n in sorted(os.listdir(fd)): visit(os.path.join(p,n))
        os.close(fd)
for p in sys.argv[1:]:
    if os.path.lexists(p): visit(p)
print(h.hexdigest())
""", data, private)

    def test(kind, want, reject=False, transform=lambda x:x, missing=False):
        raw = (source / (kind + ".yaml")).read_text()
        raw = raw.replace("ghcr.io/chengslog/layolink-server@"+chr(36)+"{CHECK_DIGEST:?}", image)
        fixture = root / "case.yaml"
        fixture.write_text(transform(raw))
        dc = ["docker", "compose", "-p", project, "-f", str(fixture)]
        before = snap()
        assert unchanged()
        if missing:
            rc = subprocess.run([*dc, "up", "-d", "--pull", "never", "--no-build"],
                                capture_output=True, timeout=30).returncode
            assert rc != 0 and not data.exists() and not private.exists()
            run(*dc, "down")
            print("PASS absent bind sources not created")
            return
        run(*dc, "create", "--no-build", "--pull", "never")
        cid = run(*dc, "ps", "-aq")
        assert len(cid.split()) == 1
        try:
            obj = json.loads(run("docker", "inspect", cid))[0]
            host = obj["HostConfig"]
            assert host["ReadonlyRootfs"] and not host["Privileged"] and host["NetworkMode"] == "none"
            assert not host["PortBindings"] and host["RestartPolicy"]["Name"] in ("no", "")
            assert obj["Config"]["Healthcheck"]["Test"] == ["NONE"]
            assert len(obj["Mounts"]) == (2 if kind == "pair" else 0)
            assert all(not m["RW"] and m["Type"] == "bind" for m in obj["Mounts"])
            run("docker", "start", cid)
            code = run("docker", "wait", cid)
            r = subprocess.run(["docker", "logs", cid], text=True, capture_output=True, check=True)
            lines = r.stdout.splitlines()
            assert code == ("2" if reject else "0") and not r.stderr
            assert lines[0] == "R00_READ_ONLY WRITE_DB_KEYS_UNTESTED" and lines[-1] == want
            assert set(lines[1:]) <= {"P00_START_OK", "D00_DROP_OK", "M00_READ_ONLY_OK", want}
            assert all(x not in r.stdout for x in (poison, marker, str(root), "/data", "/private"))
            assert unchanged() and snap() == before
            print("PASS", want, "metadata unchanged, no sentinel access", flush=True)
        finally:
            run(*dc, "down")

    test("identity", "R01_MOUNTS_UNTESTED")
    test("identity", "P05_CAP_SET", True, lambda x:x.replace(", SETPCAP", ""))
    test("pair", "", missing=True)
    sudo("install", "-d", "-m", "0755", data, private)
    test("pair", "R02_EMPTY_TAGS_NA")
    sudo("python3", "-I", "-c", "import os,sys;os.setxattr(sys.argv[1],'user.test',b'1')", data)
    test("pair", "A_XATTR", True)
    sudo("python3", "-I", "-c", "import os,sys;os.removexattr(sys.argv[1],'user.test')", data)
    sudo("python3", "-I", "-c", """
import os,struct,sys
acl=struct.pack('<I',2)+b''.join(struct.pack('<HHI',k,v,0xffffffff) for k,v in [(1,7),(4,5),(32,5)])
os.setxattr(sys.argv[1],'system.posix_acl_default',acl)
""", private)
    test("pair", "B_ACL", True)
    sudo("python3", "-I", "-c", "import os,sys;os.removexattr(sys.argv[1],'system.posix_acl_default')", private)
    sudo("chown", "1000:1000", data)
    sudo("chmod", "0700", data)
    test("pair", "M09_PARTIAL", True)
    sudo("chown", "1000:1000", private)
    sudo("chmod", "0700", private)
    test("pair", "A_NO_TAG", True)
    other = ".layolink-new-" + secrets.token_hex(16)
    for p in (data / marker, private / other):
        sudo("install", "-d", "-o", "1000", "-g", "1000", "-m", "0700", p)
    test("pair", "M10_TAG_MISMATCH", True)
    sudo("mv", private / other, private / marker)
    sudo("ln", sentinel, data / "sync.db")
    sudo("ln", sentinel, private / "admin")
    sudo("ln", "-s", "../sync.db", private / poison)
    assert not unchanged()  # hard links to sentinel changed its link count
    test("pair", "R04_TAG_MATCH")
    sudo("mv", private / marker, private / "saved")
    sudo("ln", "-s", "saved", private / marker)
    test("pair", "B_TAG_TYPE", True)
    print("PASS isolated Compose privacy, successful and rejected paths")


if __name__ == "__main__":
    try:
        validate()
    except Exception as e:
        import traceback
        print("FAIL", type(e).__name__, [f.lineno for f in traceback.extract_tb(e.__traceback__) if f.filename == __file__])
        sys.exit(1)
