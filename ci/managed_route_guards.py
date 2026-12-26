"""Negative cases on the synthetic route tree in this CI job only."""
import os
import secrets
import subprocess
import struct

from container import IMAGE, sudo


def probe(stack, healthy):
    status = stack.admin("health", method="GET", expected=200 if healthy else 503)
    assert status["ok"] == healthy
    check = subprocess.run(["docker", "exec", stack.id, "/layolink", "probe-nas-managed"],
                           capture_output=True, timeout=20)
    assert check.returncode == (0 if healthy else 1)
    assert b"LAB_FORBIDDEN" not in check.stdout + check.stderr


def metadata_only(s, protected):
    # A successful probe must not read the protected bytes. Do not log
    # paths or contents. Prove the watch itself works after the check.
    watch = """
from ctypes import CDLL
import os, select, sys
lib=CDLL(None)
fd=lib.inotify_init1(os.O_CLOEXEC|os.O_NONBLOCK)
assert fd>=0
for record in sys.argv[1:]:
    assert lib.inotify_add_watch(fd, os.fsencode(record), 1)>=0
print("ready", flush=True)
assert input()=="done" and not select.select([fd],[],[],0)[0]
with open(sys.argv[1],"rb") as sample:
    assert sample.read(1)
assert select.select([fd],[],[],1)[0]
os.close(fd)
print("verified")
"""
    with subprocess.Popen(["sudo", "-n", "python3", "-I", "-c", watch, *protected],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as reader:
        try:
            assert reader.stdout.readline().strip() == "ready"
            probe(s, True)
            result, _ = reader.communicate("done\n", timeout=10)
            assert reader.returncode == 0 and result.strip() == "verified"
        finally:
            if reader.poll() is None:
                reader.stdin.close()
    print("PASS managed route independent HTTPS health and Docker probe, zero protected byte-access events, positive watch control", flush=True)


def rejected_renewal(s):
    probe(s, False)
    revision = s.admin("status")["services"]["revision"]
    result = s.admin("services", {"operation": "renew", "domain": "dav.example.test", "revision": revision},
                     expected=409)
    assert result == {"error": "route_storage"}


def live_changes(s, service):
    # Same bytes/owner but different directory identity. Neither the
    # health probe nor an independent retry may accept the substitution.
    original, copy = s.tmp / "retained", s.tmp / "copy"
    probe(s, True)
    sudo("mv", service, original)
    try:
        sudo("cp", "-a", original, service)
        assert sudo("stat", "-c", "%i", service) != sudo("stat", "-c", "%i", original)
        rejected_renewal(s)
        sudo("mv", service, copy)
    finally:
        sudo("mv", original, service)
    probe(s, True)
    # Exercise the parent book and the child record independently.
    current = service / "current"
    sudo("mv", current, original)
    try:
        sudo("cp", "-a", original, current)
        assert sudo("stat", "-c", "%i", current) != sudo("stat", "-c", "%i", original)
        rejected_renewal(s)
        sudo("mv", current, s.tmp / "file-copy")
    finally:
        sudo("mv", original, current)
    # A restored record has a new ctime. Reopen the original in a new
    # process to establish a fresh validated receipt.
    print("PASS managed route live directory and file substitution rejected by health, probe and renew", flush=True)


def guards(s, data, service, stable):
    assert os.environ["GITHUB_ACTIONS"] == "true" and s.tmp.name == "four"
    assert service.parent.parent.parent.parent == s.tmp
    home = service.parent
    current = service / "current"
    holding = s.tmp / "held"
    saved = sudo("sha256sum", *stable, data / "sync.db")
    sim = os.environ.get("SIMULATED_UG_IMAGE")

    def snapshot():
        # Only one digest leaves this process. Includes ACLs, modes,
        # content and inode numbers of the disposable fixture, never logs.
        return sudo("python3", "-I", "-c", """
import hashlib, os, stat, sys
from pathlib import Path
h=hashlib.sha256()
def visit(p):
    s=p.lstat()
    h.update(repr((p.name,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)).encode())
    if stat.S_ISLNK(s.st_mode):
        h.update(os.readlink(p).encode())
        return
    for k in sorted(os.listxattr(p)):
        h.update(k.encode())
        h.update(os.getxattr(p,k))
    if stat.S_ISDIR(s.st_mode):
        for child in sorted(p.iterdir()): visit(child)
    elif stat.S_ISREG(s.st_mode):
        h.update(p.read_bytes())
for name in ('private','data','Apps','backups'): visit(Path(sys.argv[1])/name)
print(h.hexdigest())
""", s.tmp)

    def refuse(case, reason, image=IMAGE):
        initial = snapshot()
        s.launch(image, failure=["AUX APPS PAIR_REVIEW", "AUX BACKUPS PAIR_REVIEW", "STORAGE " + reason])
        assert initial == snapshot(), case
        print("PASS managed route refusal, no protected changes", case, reason, flush=True)

    def keep(p):
        sudo("mv", p, s.tmp / ("held-" + secrets.token_hex(6)))

    def replace(p, case, reason, install):
        sudo("mv", p, holding)
        try:
            install(p)
            refuse(case, reason)
            keep(p)
        finally:
            sudo("mv", holding, p)

    def link(p):
        sudo("ln", "-s", "not-a-target", p)

    def sample(p, mode="0600", owner="1000"):
        sudo("install", "-m", mode, "-o", owner, "-g", "1000", holding, p)

    def attribute(p, key, value):
        sudo("python3", "-I", "-c", "import os,sys; os.setxattr(sys.argv[1],sys.argv[2],bytes.fromhex(sys.argv[3]))",
             p, key, value.hex())

    def rotated(label):
        return home / ("service-" + label)

    sudo("mv", service, holding)
    try:
        refuse("missing-active", "B_ROUTE_MISSING")
    finally:
        sudo("mv", holding, service)
    replace(service, "linked-directory", "B_TREE", link)
    replace(current, "linked-record", "B_ROUTE_NODE", link)
    replace(current, "foreign-owner", "B_ROUTE_NODE", lambda p: sample(p, owner="23077"))
    replace(current, "shared-key", "B_ROUTE_NODE", lambda p: sample(p, mode="0644"))
    replace(current, "invalid-envelope", "B_ROUTE_RECORD",
            lambda p: sudo("install", "-m", "0600", "-o", "1000", "-g", "1000", data / "lab-ca.pem", p))
    for name, reason in [(rotated("A"*64), "B_TREE"), (rotated("a"*63), "B_TREE"),
                         (rotated("a"*64), "B_ROUTE_RECORD")]:
        sudo("mv", service, name)
        try:
            refuse("wrong-hash-or-case", reason)
        finally:
            sudo("mv", name, service)
    extra = service / "nested"
    sudo("install", "-d", "-m", "0700", "-o", "1000", "-g", "1000", extra)
    refuse("nested", "B_ROUTE_NAME")
    keep(extra)
    for part in ("account", "dns", "x.pending", ".new-a", "456.pending"):
        extra = service / part
        sudo("cp", "-a", service / "schedule", extra)
        refuse("foreign-name-or-AAD", "B_ROUTE_RECORD" if part == "456.pending" else "B_ROUTE_NAME")
        keep(extra)
    sudo("ln", current, holding)
    try:
        refuse("hardlink", "B_ROUTE_NODE")
    finally:
        sudo("unlink", holding)
    original = service
    sudo("chmod", "0750", original)
    try:
        refuse("permissive-directory", "B_ROUTE_NODE")
    finally:
        sudo("chmod", "0700", original)
    def named_access(p):
        sample(p)
        entries = [(1, 6, -1), (2, 4, 23077), (4, 0, -1), (16, 4, -1), (32, 0, -1)]
        attribute(p, "system.posix_acl_access", struct.pack("<I", 2) + b"".join(struct.pack("<HHi", *a) for a in entries))
        assert sudo("stat", "-c", "%a", p) == "640"
    replace(current, "named-direct-posix-read", "B_ROUTE_NODE", named_access)

    def unsupported(p):
        sample(p)
        attribute(p, "user.NTACL", b"not-readable-by-service")
    replace(current, "unsupported-direct", "NODE_ATTR_UNKNOWN", unsupported)

    if sim:
        # Only the generated image translates this name into a simulated
        # direct ACL. Real DAC/links and descriptor operations are unchanged.
        for node in (current, service):
            sudo("mv", node, holding)
            try:
                sudo("cp", "-a", holding, node)
                attribute(node, "user.lab.self", struct.pack("<HHHHIHHII", 1, 0, 18, 0, 4, 0, 0, 0xffffffff, 0))
                refuse("simulated-direct-grant", "NODE_UG_SELF_GRANT", sim)
                keep(node)
            finally:
                sudo("mv", holding, node)
        for key in ("pseudo", "merged", "bit"):
            attribute(service, "user.lab." + key, b"opaque-projection")
    # The actual Linux default has a named entry. The kernel constrains
    # new records by 0600; the server only checks their direct ACL.
    entries = [(1, 7, -1), (2, 7, 23077), (4, 0, -1), (16, 7, -1), (32, 0, -1)]
    attribute(service, "system.posix_acl_default", struct.pack("<I", 2) + b"".join(struct.pack("<HHi", *a) for a in entries))
    assert saved == sudo("sha256sum", *stable, data / "sync.db")
    print("PASS managed route old database, credentials and all protected records unchanged across refusals", flush=True)
