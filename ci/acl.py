"""Only called inside the synthetic Docker fixture on an isolated runner."""
import errno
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


def prepare(roots, scenario):
    for p in roots:
        if scenario == "unsafe" and p == roots[1]:
            os.setxattr(p, DEFAULT, acl(mask=7))
        elif scenario == "combined":
            os.setxattr(p, "user.sample_acl", b"synthetic")
            os.setxattr(p, "user.extra", b"synthetic")
            try:
                os.setxattr(p, "opaque.meta", b"synthetic")
            except OSError as error:
                assert error.errno == errno.EOPNOTSUPP
                print("standard runner lacks custom namespace")
        elif scenario == "opaque" and p == roots[0]:
            os.setxattr(p, "user.unknown_acl", b"synthetic")
        elif scenario == "other-side" and p == roots[1]:
            os.setxattr(p, "user.opaque", b"synthetic")
        elif scenario == "blocked" and p == roots[1]:
            os.setxattr(p, ACCESS, acl(uid=1000, perm=4))
        elif scenario == "writable" and p == roots[0]:
            os.setxattr(p, ACCESS, acl(mask=7))
        elif scenario == "simple":
            os.setxattr(p, DEFAULT, struct.pack("<I", 2) + b"".join(
                struct.pack("<HHi", k, v, -1) for k, v in [(1, 7), (4, 5), (32, 5)]))
        else:
            os.setxattr(p, DEFAULT, acl())
            os.setxattr(p, ACCESS, acl())

    if scenario in ("child-a", "child-b", "partial", "unmarked"):
        for i, p in enumerate(roots):
            if scenario == "partial" and i == 1:
                continue
            child = p / ".layolink-store"
            child.mkdir(mode=0o700)
            if scenario == "child-" + ("a", "b")[i]:
                os.setxattr(child, "user.unknown_acl", b"synthetic")
            if scenario != "partial":
                os.chown(child, 1000, 1000)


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
    elif operation == "outsider":
        outsider(roots)
    else:
        prepare(roots, operation)
