"""Only called inside the synthetic Docker fixture on an isolated runner."""
import hashlib
import os
import struct
import subprocess
import sys
from pathlib import Path

ACCESS = "system.posix_acl_access"
DEFAULT = "system.posix_acl_default"
ROLE = 23077


def acl(uid=ROLE, perm=7, mask=5):
    # Named rwx entry constrained by a read/execute mask.
    entries = [(1, 7, -1), (2, perm, uid), (4, 5, -1), (16, mask, -1), (32, 5, -1)]
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHi", *e) for e in entries)


def parents(roots, children=False):
    result = []
    for root in roots:
        s = root.stat()
        attrs = sorted((k, os.getxattr(root, k)) for k in os.listxattr(root))
        result.append((s.st_ino, s.st_mode, s.st_uid, s.st_gid, attrs))
        child = root / ".layolink-store"
        if children:
            result.append(sorted(os.listdir(root)))
        if children and child.exists():
            c = child.stat()
            result.append((c.st_ino, c.st_uid, c.st_gid, c.st_mode, c.st_ctime_ns,
                           sorted((k, os.getxattr(child, k)) for k in os.listxattr(child)),
                           sorted(os.listdir(child))))
    return hashlib.sha256(repr(result).encode()).hexdigest()


def outsider(roots):
    # Start in the fixture so that the runner's own private ancestors
    # cannot cause false positives. Prove the ACL principal can see the
    # enclosing directory, yet cannot enter or replace the service child.
    os.chdir(roots[0].parent)
    os.setgroups([])
    os.setgid(ROLE)
    os.setuid(ROLE)
    for root in roots:
        outer = Path(root.name)
        child = outer / ".layolink-store"
        assert os.access(outer, os.R_OK | os.X_OK) and not os.access(outer, os.W_OK)
        assert list(outer.iterdir()) == [child]
        assert not os.access(child, os.R_OK | os.X_OK)
        try:
            child.rename(outer / "replaced")
        except PermissionError:
            pass
        else:
            raise AssertionError("child replaced")
        try:
            list(child.iterdir())
        except PermissionError:
            continue
        raise AssertionError("private child accessible")


def mock_ug(p, scenario):
    # Only the scratch test binary maps these names to a simulated provider.
    # The production binary never interprets a user.* payload.
    def ace(tag, rights, flags, uid):
        return struct.pack("<HHHHIHHII",1,0,tag,0,rights,flags,0,uid,0)
    def put(key, raw):
        os.setxattr(p, "user.lab."+key, raw)
    bits=0x340
    if scenario=="flag-denied": bits|=0x20
    if scenario=="inactive": bits=3
    if scenario=="projected": bits=0x13
    put("bit",struct.pack("<I",bits))
    put("ver",struct.pack("<Q",13))
    if scenario=="projected":
        os.setxattr(p,"user.lab_acl_marker",b"not-exported")
        os.setxattr(p,"user.lab_marker",b"not-exported")
        return
    private=ace(6,0x7fcf,6,1000)
    other=ace(18,0x1c5,0,0xffffffff)
    inherited=ace(6,0x7fcf,6,1000)
    if scenario=="ug-default": inherited=ace(18,4,2,0xffffffff)
    if scenario=="ug-parent": other=ace(10,0x2000,0,ROLE)
    if scenario=="ug-delete": other=ace(6,0x1000,0,ROLE)
    if scenario=="ug-acl": other=ace(6,0x800,0,ROLE)
    if scenario=="ug-version": private=b"malformed"
    if scenario=="ug-hidden": private=ace(18,4,0,0xffffffff)
    if scenario=="ug-direct": private=ace(18,0x2000,0,0xffffffff)
    put("pseudo",inherited if scenario!="inactive" else b"")
    if scenario!="inactive":
        put("self",private)
        put("merged",private+other[4:])


def prepare(roots,scenario):
    for i,p in enumerate(roots):
        if scenario in ("projected","strict-projected","projected-bad-default"):
            mock_ug(p,"projected")
            if scenario=="projected-bad-default" and i:
                os.setxattr(p,DEFAULT,acl(mask=7))
            else:
                assert len(os.listxattr(p))==4 and not list(p.iterdir())
            continue
        if scenario in ("native","strict-opaque"):
            os.setxattr(p,"user.synthetic_acl",b"not-exported")
            os.setxattr(p,"user.synthetic",b"not-exported")
            assert len(os.listxattr(p))==2 and not list(p.iterdir())
            continue
        if scenario in ("flag-denied","ug-parent","ug-default","ug-delete","ug-acl","ug-version","ug-direct") and i==1:
            mock_ug(p,scenario)
            continue
        if scenario=="foreign-acl" and i:
            os.setxattr(p,"user.NTACL",b"not-exported")
        if scenario=="inactive":
            mock_ug(p,scenario)
        if scenario=="unsafe" and i==1:
            os.setxattr(p,DEFAULT,acl(mask=7))
        elif scenario=="blocked" and i==1:
            os.setxattr(p,ACCESS,acl(uid=1000,perm=4))
        elif scenario=="writable" and i==0:
            os.setxattr(p,ACCESS,acl(mask=7))
        elif scenario!="plain":
            os.setxattr(p,DEFAULT,acl())
            os.setxattr(p,ACCESS,acl())
        if scenario in ("partial","child-foreign","unmarked","ug-hidden","unexpected-inner"):
            if scenario=="partial" and i: continue
            child=p/".layolink-store"
            child.mkdir(mode=0o700)
            if scenario=="child-foreign" and i: os.setxattr(child,"user.NTACL",b"not-exported")
            if scenario=="ug-hidden" and i: mock_ug(child,scenario)
            if scenario=="unexpected-inner" and i: os.chmod(child,0o755)
            os.chown(child,1000,1000)


def dac_control(roots):
    # Standard Linux only. Fake user.* keys are set by the directory owner.
    # They are never consulted by this access check. Do not read their values.
    os.chdir(roots[0].parent)
    folders = [Path(root.name) for root in roots]
    for root in folders:
        child = root / ".layolink-store"
        child.mkdir(mode=0o700)
        os.chown(child, 1000, 1000)

    def can_create(path):
        try:
            fd = os.open(path / "probe", os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        except PermissionError:
            return False
        os.close(fd)
        os.unlink(path / "probe")
        return True

    for payload in (None, b"synthetic-on", b"synthetic-off"):
        for root in folders:
            if payload is not None:
                os.setxattr(root, "user.lab_acl_marker", payload)
                os.setxattr(root, "user.lab_marker", payload)
            assert not (set(os.listxattr(root)) & {ACCESS,DEFAULT})
        for uid in (1000,ROLE):
            pid=os.fork()
            if pid==0:
                try:
                    os.setgroups([])
                    os.setgid(uid)
                    os.setuid(uid)
                    for root in folders:
                        assert len(list(root.iterdir()))==1
                        assert not can_create(root)
                        assert can_create(root/".layolink-store")==(uid==1000)
                        try:
                            os.setxattr(root,"user.lab_acl_marker",b"attempt")
                        except PermissionError:
                            pass
                        else:
                            raise AssertionError("unexpected metadata write")
                    os._exit(0)
                except BaseException:
                    os._exit(1)
            assert os.waitpid(pid,0)==(pid,0)


def invoke(base, action):
    return subprocess.check_output(["sudo", "-n", "python3", "-I", __file__, str(base), action],
                                   text=True, stderr=subprocess.PIPE).strip()


if __name__ == "__main__":
    base = Path(sys.argv[1])
    assert base.name.startswith("ll-acl-") and os.getuid() == 0
    roots = [base / name for name in ("data", "private")]
    operation = sys.argv[2]
    if operation in ("snapshot", "tree"):
        print(parents(roots, operation == "tree"))
    elif operation == "dac-control":
        dac_control(roots)
    elif operation == "outsider":
        outsider(roots)
    else:
        prepare(roots, operation)
