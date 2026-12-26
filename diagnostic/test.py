"""Isolated runner only. Never print fixture names, raw logs, or Docker errors."""
import ctypes
import re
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

    def test(kind, want, code=0, transform=lambda x:x, missing=False):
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
            assert rc != 0 and snap() == before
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
            assert obj["Config"]["Entrypoint"]==["/check"]
            run("docker", "start", cid)
            result = run("docker", "wait", cid)
            r = subprocess.run(["docker", "logs", cid], text=True, capture_output=True, check=True)
            lines = r.stdout.splitlines()
            # Check exact classes and privacy without echoing raw output on failure.
            assert not r.stderr and lines[0] == "R10_READ_ONLY WRITE_DB_KEYS_GRANTS_INHERIT_SHARE_UNTESTED"
            assert all(x not in r.stdout for x in (poison, marker, str(root), "/data", "/private","user.","1000","0:0","SYNTHETIC"))
            assert all(re.fullmatch("[A-Z0-9_+= ]+",x) for x in lines)
            assert result == str(code)
            for expected in want:
                assert any(expected in ln for ln in lines)
            if kind=="pair" and "M03_SOURCE" not in want:
                assert "D00_DROP_OK" in lines and "M00_READ_ONLY_OK" in lines
            assert unchanged() and snap() == before
            print("PASS", ",".join(want), "exit",code,"metadata unchanged; no sentinel access", flush=True)
        finally:
            run(*dc, "down")

    def apply(*args):
        sudo("python3","-I","-c", """
import os,sys,struct
a,b,name,token,op=sys.argv[1:]
def posix(default, other):
    return struct.pack('<I',2)+b''.join(struct.pack('<HHI',k,v,0xffffffff) for k,v in [(1,7),(4,5),(32,other)])
if op=='mix':
    os.setxattr(a,'system.posix_acl_default',posix(True,5))
    for k in ['user.rsync.%aacl','user.rsync.%stat','user.data_check.status','user.SAMBA_PAI','user.DosAttrib','user.'+token+'acl','user.'+token]:
        os.setxattr(a,k,token.encode())
    for k in ['user.rsync.%dacl','user.no_permission_hide.status','user.DOSATTRIB','user.NTACL','user.ug.'+token]:
        os.setxattr(b,k,token.encode())
elif op=='clear':
    for p in (a,b):
        for k in os.listxattr(p):
            if k.startswith('user.') or k=='system.posix_acl_default':os.removexattr(p,k)
elif op=='unsafe':
    os.setxattr(b,'system.posix_acl_default',posix(True,7))
elif op=='traverse':
    os.setxattr(a,'system.posix_acl_access',struct.pack('<I',2)+b''.join(struct.pack('<HHI',k,v,i) for k,v,i in [(1,7,0xffffffff),(2,0,1000),(4,5,0xffffffff),(16,5,0xffffffff),(32,5,0xffffffff)]))
elif op=='reset-access':
    os.removexattr(a,'system.posix_acl_access')
""",data,private,child,poison,*args)
    child=".layolink-store"
    test("identity", ["R01_MOUNTS_UNTESTED"])
    test("identity", ["P05_CAP_SET"], 2, lambda x:x.replace(", SETPCAP", ""))
    test("pair", [], missing=True)
    sudo("install", "-d", "-m", "0755", data)
    test("pair", [], missing=True)
    sudo("install", "-d", "-m", "0755", private)
    test("pair", ["A NEW_EMPTY","B NEW_EMPTY","A_OUT OPEN_OK","B_OUT OPEN_OK","A_IN ABSENT OPEN_UNTESTED","B_IN ABSENT OPEN_UNTESTED","UNKNOWN_NO","POSIX_NOT_LISTED","UG_SELF=","UG_INHERIT=","UG_PSEUDO=","R11_NO_OBSERVED_CONFLICT"])
    apply("mix")
    test("pair",["OBS_CHECK","OBS_HIDE","RS_ACCESS","RS_DEFAULT","RS_STAT","SMB_PAI","SMB_DOS3","SMB_USER_ACL","X_USER_ACL","X_USER","UNKNOWN_YES","POSIX_RULES_OK","R13_REVIEW_REQUIRED"],3)
    apply("clear")
    apply("unsafe")
    test("pair",["B_PRE PX_DEFAULT UNKNOWN_NO POSIX_STOP","R12_VISIBLE_STOP"],2)
    apply("clear")
    apply("traverse")
    test("pair",["A_PRE PX_ACCESS UNKNOWN_NO POSIX_STOP","A_OUT OPEN_FAILED","B_OUT OPEN_OK","R12_PAIR_CONFLICT"],2)
    apply("reset-access")
    sudo("install","-d","-o","1000","-g","1000","-m","0700",data/child)
    test("pair",["A NEW_CHILD_ONLY","A INCOMPLETE","B NEW_EMPTY","R12_PAIR_CONFLICT"],2)
    sudo("install","-d","-o","1000","-g","1000","-m","0700",private/child)
    for p in (data,private):
        sudo("install","-d","-o","1000","-g","1000","-m","0700",p/child/marker)
        sudo("ln",sentinel,p/child/poison)
    assert not unchanged()
    test("pair",["A_IN OPEN_OK","B_IN OPEN_OK","L01_TAG_SHAPE_MATCH CORE_BINDING_UNTESTED","R11_NO_OBSERVED_CONFLICT"])
    sudo("mv",private/child/marker,private/child/(".layolink-new-"+secrets.token_hex(16)))
    test("pair",["R12_PAIR_CONFLICT"],2)
    sudo("mv",private/child,root/"held")
    sudo("ln","-s",str(sentinel),private/child)
    test("pair",["B CHILD_UNSAFE","R12_PAIR_CONFLICT"],2)
    sudo("install","-d","-m","0755",root/"elsewhere")
    test("pair",["M03_SOURCE"],2,lambda x:x.replace("./private","./elsewhere"))
    print("PASS exact metadata, mixed classes, POSIX, service access, partial, mismatch, link, mount source, immutable root, no ports/network/healthcheck/restart")

if __name__ == "__main__":
    try:
        validate()
    except Exception as e:
        import traceback
        print("FAIL", type(e).__name__, [f.lineno for f in traceback.extract_tb(e.__traceback__) if f.filename == __file__])
        sys.exit(1)
