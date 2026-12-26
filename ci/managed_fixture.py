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
                           sorted(os.listdir(child)),
                           (child/"sentinel").read_bytes() if (child/"sentinel").is_file() else b""))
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
    # Different widths and opaque, even malformed, propagation views.
    # Only the test fixture can see these synthetic bytes.
    put("bit",struct.pack("<I" if p.name=="data" else "<Q",0x240))
    put("ver",struct.pack("<Q",13))
    put("pseudo",ace(18,4,2,0xffffffff) if p.name=="data" else b"malformed")
    put("merged",ace(18,0x2000,0,0xffffffff))
    if scenario=="projected":
        os.setxattr(p,"user.lab_acl_marker",b"not-exported")
        os.setxattr(p,"user.lab_marker",b"not-exported")
        return
    private=ace(6,0x7fcf,6,1000)
    if scenario=="ug-parent": private+=ace(10,0x2000,0,ROLE)[4:]
    if scenario=="ug-delete": private+=ace(6,0x1000,0,ROLE)[4:]
    if scenario=="ug-acl": private+=ace(6,0x800,0,ROLE)[4:]
    if scenario=="ug-version": private=b"malformed"
    if scenario=="ug-hidden": private=ace(18,4,0,0xffffffff)
    if scenario=="ug-direct": private=ace(18,0x2000,0,0xffffffff)
    put("self",private)


def prepare(roots,scenario):
    for i,p in enumerate(roots):
        if scenario.startswith("residue-"):
            side=scenario.removeprefix("residue-")
            if side=="a" and i or side=="b" and not i:
                continue
            child=p/".layolink-store"
            child.mkdir(mode=0o700)
            if side=="content" and i:
                (child/"sentinel").write_bytes(b"must stay intact")
            if i:
                os.chown(child,1000,1000)
            continue
        if scenario in ("projected","strict-projected"):
            mock_ug(p,"projected")
            assert len(os.listxattr(p))==6 and not list(p.iterdir())
            continue
        if scenario in ("native","strict-opaque"):
            os.setxattr(p,"user.synthetic_acl",b"not-exported")
            os.setxattr(p,"user.synthetic",b"not-exported")
            assert len(os.listxattr(p))==2 and not list(p.iterdir())
            if scenario=="native":
                os.setxattr(p,DEFAULT,acl(mask=7))
            continue
        if scenario=="delegated":
            os.setxattr(p,DEFAULT,acl(mask=7))
            os.setxattr(p,ACCESS,acl())
            os.setxattr(p,"user.rsync.%dacl",b"not-exported")
            continue
        if scenario=="strict-default":
            os.setxattr(p,DEFAULT,acl(mask=7))
            continue
        if scenario=="ug-io" and i:
            os.setxattr(p,"user.lab.control",b"@io")
            continue
        if scenario in ("ug-parent","ug-delete","ug-acl","ug-version","ug-direct") and i==1:
            mock_ug(p,scenario)
            continue
        if scenario=="foreign-acl" and i:
            os.setxattr(p,"user.NTACL",b"not-exported")
        if scenario=="blocked" and i==1:
            os.setxattr(p,ACCESS,acl(uid=1000,perm=4))
        elif scenario=="writable" and i==0:
            os.setxattr(p,ACCESS,acl(mask=7))
        elif scenario not in ("plain","ug-child-before","ug-child-after"):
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
    elif operation=="output-snapshot":
        captured=[]
        for p in (base/"Apps",base/"backups"):
            st=p.stat()
            captured.append((st.st_ino,st.st_gid,st.st_mode,sorted((k,os.getxattr(p,k)) for k in os.listxattr(p))))
        print(hashlib.sha256(repr(captured).encode()).hexdigest())
    elif operation=="aux-acl":
        os.setxattr(base/"Apps",ACCESS,acl(uid=1000,perm=5))
        os.setxattr(base/"backups",ACCESS,acl(uid=1000,perm=7,mask=7))
    elif operation=="aux-ug":
        mock_ug(base/"Apps","ug-direct")
        os.setxattr(base/"backups","user.NTACL",b"not-exported")
    elif operation=="aux-service":
        os.setxattr(base/"Apps","user.lab.control",b"@deny")
    elif operation.startswith("outputs-"):
        for p in (base/"Apps",base/"backups"):
            assert not list(p.iterdir()) and p.stat().st_uid==0
            if operation=="outputs-projected": mock_ug(p,"projected")
            if operation=="outputs-delegated": os.setxattr(p,DEFAULT,acl(mask=7))
            if operation=="outputs-native": os.setxattr(p,"user.synthetic_acl",b"opaque")
    elif operation == "dac-control":
        dac_control(roots)
    elif operation == "outsider":
        outsider(roots)
    else:
        prepare(roots, operation)
