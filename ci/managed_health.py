"""Only called against the CI-created, non-published internal test service."""
import os
import re
import secrets
import subprocess

from container import docker, eventually, sudo


def live_probe(s, data, private, mode, *, previous=False):
    assert os.getenv("GITHUB_ACTIONS") == "true"
    assert data.parent.parent == private.parent.parent and data.parent.parent.name.startswith("ll-acl-")
    root = data.parent.parent
    vault = private / "layolink"

    def probe():
        p = subprocess.run(["docker", "exec", s.id, "/layolink", "probe-nas-managed"],
                           text=True, capture_output=True, timeout=15)
        codes = re.findall(r"^STORAGE ([A-Z0-9_]+)$", p.stderr, re.M)
        assert p.returncode in (0, 1) and len(codes) <= 1
        return "OK" if p.returncode == 0 else (codes[0] if codes else "STOP")

    def current():
        return docker("inspect", "--format", "{{.State.Health.Status}}", s.id)

    def interrupted(kind, source, destination):
        assert probe() == "OK"
        before = sudo("stat", "-c", "%i:%a:%u:%g:%s", source)
        sudo("mv", source, destination)
        try:
            status = probe()
            print("LIVE", mode, kind, status, flush=True)
            if kind == "mismatched-tag":
                assert status == "PAIR_MISMATCH"
            if kind == "missing-tag":
                assert status == "B_TAG"
            if kind.startswith("missing-") and kind != "missing-tag" and not previous:
                assert status == "PAIR_LIVE"
            if mode == "native" and kind == "missing-master":
                eventually(lambda: current() == "unhealthy", 50)
                print("PASS live Docker health turned unhealthy with missing master, no automatic restart", flush=True)
            assert sudo("test", "!", "-e", source) == ""
            assert before == sudo("stat", "-c", "%i:%a:%u:%g:%s", destination)
        finally:
            sudo("mv", destination, source)
        assert probe() == "OK"

    marker = sudo("find", private, "-maxdepth", "1", "-name", ".layolink-new-*")
    assert len(marker.splitlines()) == 1
    interrupted("mismatched-tag", marker, private / (".layolink-new-" + secrets.token_hex(16)))
    interrupted("missing-tag", marker, root / "held")
    for name, p in [("missing-master", vault / "master"), ("missing-link", data / ".layolink-volume"),
                    ("missing-private-link", vault / "volumes")]:
        interrupted(name, p, root / "held")
    # Same bytes and owner, different inode. Only the live service can know
    # this is not the binding it opened. No application payload is logged.
    peer = data / ".layolink-volume"
    held = root / "kept-original"
    sudo("mv", peer, held)
    try:
        sudo("cp", "--preserve=all", held, peer)
        assert sudo("stat", "-c", "%i", peer) != sudo("stat", "-c", "%i", held)
        status = probe()
        print("LIVE", mode, "substituted-link", status, flush=True)
        if not previous:
            assert status == "STOP"
    finally:
        sudo("mv", peer, root / "copy")
        sudo("mv", held, peer)
    if not previous:
        eventually(lambda: current() == "healthy")
    assert probe() == "OK"
