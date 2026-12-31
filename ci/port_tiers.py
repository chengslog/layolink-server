"""Exercise the built image on an internal bridge with synthetic TLS, DNS and data."""
import http.client
import os
from pathlib import Path
import re
import socket
import ssl
import tempfile

from container import IMAGE, bridge, eventually, sudo
from managed_routes import route_stack


def anonymous(s, label, port):
    name = label + ".example.test"
    client = http.client.HTTPConnection(s.ip6, 8443)
    ctx = ssl.create_default_context(cafile=str(s.root))
    with socket.create_connection((s.ip6, 8443), timeout=8) as sock:
        client.sock = ctx.wrap_socket(sock, server_hostname=name)
        try:
            client.request("GET", "/", headers={"Host": name + ":18443"})
            response = client.getresponse()
            assert response.status == 401 and response.read() == f"fixture:{port}".encode()
        finally:
            client.close()


def exercise(tmp, gateway, ca):
    s = route_stack(tmp, gateway, ca)
    (tmp / "mode").write_text("normal")
    try:
        s.launch(IMAGE, fresh=True, independent=True)
        sudo("install", "-m", "0600", "-o", "1000", "-g", "1000", ca, s.tmp / "data/.layolink-store/lab-ca.pem")
        code = re.search(r"一次性认领码 ([0-9A-F]{24})", s.logs()).group(1)
        s.csrf = s.admin("claim", {"code": code, "password": s.password})["csrf"]
        s.admin("configure", dict(domain="sync.example.test", zone="example.test", wait=30,
                                  access="fake-id-12345", secret="dummy-password-3456", accepted=True))
        eventually(lambda: s.admin("status")["certificate"]["stage"] == "证书已加载", 90)
        status = s.admin("status")["services"]
        assert not status["rules"] and not status["broken"]
        rules = status["portRules"]
        draft = dict(operation="inspect", name="fixture", subdomain="photos", kind="web", scheme="https",
                     ip=gateway, port=9443, revision=status["revision"])

        def post(data, expected=200):
            return s.admin("services", data, expected=expected)

        for port, reason in ((18444, "admin"), (18443, "sync"), (8443, "reserved"), (8445, "reserved"),
                             (18445, "reserved"), (5006, "webdav"), (80, "protocol"), (22, "restricted")):
            denied = post(dict(draft, port=port, riskTicket="forged", riskConfirmed=True), 422)
            assert denied["reason"] == reason and "risk" not in denied and "ticket" not in denied
        assert rules["18444"] == "admin" and rules["18443"] == "sync" and rules["9443"] == "risk"
        assert rules["5006"] == "webdav" and "10443" not in rules
        assert post(dict(draft, port=5006, kind="webdav", subdomain="dav"))["status"] == 401
        print("PASS protected management, sync, legacy, protocol and dedicated WebDAV checks")
        warning = post(draft, 422)
        review = warning["risk"]
        assert warning["reason"] == "risk" and "ticket" not in warning
        assert review["target"] == "https://" + gateway + ":9443"
        assert review["public"] == "https://photos.example.test:18443/" and "访问控制" in review["warning"]
        assert post(dict(operation="cancelRisk", revision=draft["revision"], riskTicket=review["ticket"]))["ok"]
        assert post(dict(draft, riskTicket=review["ticket"], riskConfirmed=True), 409)["error"] == "route_stale"
        ticket = post(draft, 422)["risk"]["ticket"]
        assert post(dict(draft, port=5001, riskTicket=ticket, riskConfirmed=True), 409)["error"] == "route_stale"
        assert s.admin("status")["services"]["rules"] == []
        print("PASS sensitive 9443 remains off before consent, after cancellation and on a changed target")
        for label, port in (("photos", 9443), ("normal", 10443)):
            req = dict(draft, subdomain=label, port=port, revision=s.admin("status")["services"]["revision"])
            if port == 9443:
                req.update(riskTicket=post(req, 422)["risk"]["ticket"], riskConfirmed=True)
            preview = post(req)
            assert preview["sensitive"] == (port == 9443)
            assert preview["status"] == 401 and len(preview["spec"]["fingerprint"]) == 64
            assert preview["dns"] == "add"
            apply = dict(operation="apply", revision=req["revision"], ticket=preview["ticket"], confirmed=True)
            assert post(apply)["ok"]
            assert post(apply, 409)["error"] == "route_stale"
            eventually(lambda: s.ready(label), 90)
            anonymous(s, label, port)
        s.stop()
        s.launch(IMAGE, independent=True)
        for label, port in (("photos", 9443), ("normal", 10443)):
            assert s.ready(label)
            anonymous(s, label, port)
        assert s.action("disable", domain="photos.example.test", confirmed=True)["ok"]
        s.stop()
        s.launch(IMAGE, independent=True)
        assert not s.ready("photos") and s.ready("normal")
        changed = dict(draft, revision=s.admin("status")["services"]["revision"], editing="photos.example.test")
        assert post(changed, 422)["reason"] == "risk"
        anonymous(s, "normal", 10443)
        print("PASS HTTPS 9443 and ordinary 10443 live via SNI, anonymous 401, restart, disable and new review")
    finally:
        s.dc("down")
        sudo("chown", "-R", "--no-dereference", f"{os.getuid()}:{os.getgid()}", s.tmp)


if __name__ == "__main__":
    assert "GH_TOKEN" not in os.environ and "DOCKER_CONFIG" not in os.environ
    with tempfile.TemporaryDirectory(prefix="tiers-") as work:
        with bridge(Path(work), routes="tiers") as (gateway, root):
            exercise(Path(work), gateway, root)
    print("PASS exactly one preview and one final probe per route, two CNAMEs on", IMAGE, os.environ["GITHUB_SHA"])
