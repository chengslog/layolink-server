"""Isolated integration test. No public ACME, DNS, NAS, or existing data."""
import base64
import hashlib
import io
from contextlib import redirect_stdout
import http.client
import os
import socket
import ssl
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

import issue
from issue import json, x509, ec, hashes, pem, datetime, timedelta, timezone, time

domain = "sync.example.test"
now = datetime.now(timezone.utc)
root = ec.generate_private_key(ec.SECP256R1())
name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Temporary CA")])


def sign(subject, key, ca=False):
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(name)
               .public_key(key).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(days=70 if short and not ca else 1))
               .not_valid_after(now + timedelta(days=20 if short and not ca else 90))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True))
    if not ca:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(domain)]), True)
    return builder.sign(root, hashes.SHA256()).public_bytes(pem.Encoding.PEM)


def decode(s):
    return base64.urlsafe_b64decode(s + "===")


short = True
txt = {}
fail = False
delete_failure = False
orders = 0


def dns(self, params, req, runtime):
    assert self._endpoint == "alidns.aliyuncs.com"
    if params.action == "AddDomainRecord":
        q = req.query
        assert q["DomainName"] == "example.test" and q["RR"] == "_acme-challenge.sync"
        assert q["Type"] == "TXT" and not txt
        txt["123"] = q["Value"]
        return {"body": {"RecordId": "123"}}
    assert params.action == "DeleteDomainRecord"
    assert req.query == {"RecordId": "123"}
    if delete_failure:
        raise OSError("dummy")
    del txt["123"]
    return {"body": {}}


class Mock(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, value, code=200, location=None):
        self.send_response(code)
        self.send_header("Replay-Nonce", os.urandom(16).hex())
        self.send_header("Content-Type", "application/pem-certificate-chain" if isinstance(value, bytes)
                         else "application/json")
        self.send_header("Link", f'<{url}/auth>;rel="up"')
        if location:
            self.send_header("Location", url + location)
        self.end_headers()
        self.wfile.write(value if isinstance(value, bytes) else json.dumps(value).encode())

    def do_HEAD(self):
        self.reply(b"")

    def do_GET(self):
        self.reply({k: url + "/" + k for k in ("newNonce", "newAccount", "newOrder", "revokeCert")})

    def do_POST(self):
        global orders
        obj = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        identifier = dict(type="dns", value=domain)
        challenge = dict(type="dns-01", token="A"*32, url=url+"/challenge", status="pending")
        order = dict(status="pending", identifiers=[identifier], authorizations=[url+"/auth"],
                     finalize=url+"/final")
        if self.path == "/newAccount":
            jwk = json.loads(decode(obj["protected"]))["jwk"]
            if orders:
                assert jwk == self.server.jwk
            self.server.jwk = jwk
            self.reply(dict(status="valid"), 200 if orders else 201, "/account")
        elif self.path == "/newOrder":
            orders += 1
            self.server.valid = False
            self.reply(order, 201, "/order")
        elif self.path == "/auth":
            self.reply(dict(identifier=identifier, challenges=[challenge],
                            status="valid" if self.server.valid else "pending"))
        elif self.path == "/challenge":
            def digest(b):
                return base64.urlsafe_b64encode(hashlib.sha256(b).digest()).decode().rstrip("=")
            thumb = digest(json.dumps(self.server.jwk, sort_keys=True, separators=(",", ":")).encode())
            assert txt["123"] == digest((challenge["token"] + "." + thumb).encode())
            self.server.valid = True
            self.reply(challenge, 503 if fail else 200)
        elif self.path == "/final":
            csr = x509.load_der_x509_csr(decode(json.loads(decode(obj["payload"]))["csr"]))
            assert csr.is_signature_valid and self.server.valid
            self.server.cert = sign(csr.subject, csr.public_key())
            self.reply(order)
        elif self.path == "/order":
            self.reply(dict(order, status="valid", certificate=url+"/cert"))
        else:
            assert self.path == "/cert"
            self.reply(self.server.cert)


def request(token=None):
    with socket.create_connection((host, port), 2) as s:
        with ctx.wrap_socket(s, server_hostname=domain) as c:
            c.sendall(b"POST /v1/init HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
                      b"Content-Length: 2\r\nAuthorization: Bearer " + (token or b"") + b"\r\n\r\n{}")
            response = http.client.HTTPResponse(c)
            response.begin()
            assert response.status == (200 if token else 401)
            if token:
                assert json.loads(response.read())["device"] == "desktop"
            return c.getpeercert()["serialNumber"]


def wait(old=None):
    for _ in range(100):
        try:
            serial = request()
            if serial != old:
                return serial
        except ConnectionRefusedError:
            pass
        time.sleep(.15)
    raise AssertionError("TLS did not switch")


def start():
    return subprocess.Popen(["node", "server.mjs", "https"])


host = "127.0.0.1"
if os.environ.get("COMPOSE_TEST") == "isolated":
    assert os.getuid() == 1000
    os.umask(0o077)
    host, port = "sync", 8443
    ca = Path("/tls/test-ca.pem")
    ca.write_bytes(sign(name, root.public_key(), True))
    ctx = ssl.create_default_context(cafile=str(ca))
    with HTTPServer(("127.0.0.1", 0), Mock) as daemon:
        threading.Thread(target=daemon.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{daemon.server_port}"
        issue.DIRECTORY = url
        issue.Client.call_api = dns
        issue.certifi.where = lambda: str(ca)
        sleep = time.sleep
        time.sleep = lambda n: None if n == 180 else sleep(n)
        # The service trusts the test CA only after its initial startup.
        while not (issue.STATE / "start").exists():
            sleep(.25)
        issue.cycle()
        first = wait()
        assert not txt
        for f in (issue.STATE / "account.pem", issue.BUNDLE):
            assert f.stat().st_mode & 0o777 == 0o600
        fail = True
        try:
            issue.cycle()
        except issue.messages.Error:
            pass
        else:
            raise AssertionError()
        assert not txt and request() == first
        short = fail = False
        issue.cycle()
        assert wait(first) != first and not txt
        issue.cycle()
        assert orders == 3
        print("PASS isolated Compose DNS-01, failed renewal, TLS rotation and reuse")
        (issue.STATE / "done").touch()
        threading.Event().wait()
else:
    with tempfile.TemporaryDirectory() as tmp, HTTPServer(("127.0.0.1", 0), Mock) as daemon:
        threading.Thread(target=daemon.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{daemon.server_port}"
        issue.DIRECTORY = url
        issue.STATE = Path(tmp)
        issue.BUNDLE = issue.STATE / "bundle.json"
        issue.SECRET = issue.STATE / "fake"
        issue.SECRET.write_text("dummy\nfake\n")
        issue.SECRET.chmod(0o600)
        if os.name == "nt":
            class FakeSecret(type(issue.SECRET)):
                def stat(self):
                    return type("Mode", (), {"st_mode": 0o600})
            issue.SECRET = FakeSecret(issue.SECRET)
        ca = issue.STATE / "ca.pem"
        ca.write_bytes(sign(name, root.public_key(), True))
        ctx = ssl.create_default_context(cafile=str(ca))
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        os.environ.update(TLS_DOMAIN=domain, TLS_DIR=tmp, DATA_DIR=tmp, HOST="127.0.0.1",
                          PORT=str(port), ACCEPT_LE_TOS="yes", ALIDNS_ZONE="example.test",
                          NODE_EXTRA_CA_CERTS=str(ca), NO_PROXY="*")
        tokenpath = subprocess.check_output(["node", "server.mjs", "register", "desktop", "writer"])
        token = (issue.STATE / tokenpath.decode().strip()).read_bytes()
        proc = start()
        sleep = time.sleep
        with patch.object(issue.Client, "call_api", dns), patch.object(issue.certifi, "where", lambda: str(ca)), \
             patch.object(time, "sleep", lambda n: None if n == 180 else sleep(n)):
            try:
                sleep(.6)
                assert proc.poll() is None
                with socket.socket() as s:
                    assert s.connect_ex(("127.0.0.1", port)) != 0
                issue.cycle()
                assert not txt
                first = wait()
                assert request(token) == first
                before = issue.BUNDLE.read_bytes()
                fail = True
                try:
                    issue.cycle()
                except issue.messages.Error:
                    pass
                else:
                    raise AssertionError()
                assert not txt and issue.BUNDLE.read_bytes() == before
                issue.BUNDLE.write_text("{}")
                sleep(5.5)
                assert request(token) == first
                issue.BUNDLE.write_bytes(before)
                short = fail = False
                delete_failure = True
                try:
                    issue.cycle()
                except RuntimeError:
                    assert txt and (issue.STATE / "123.challenge").exists()
                else:
                    raise AssertionError()
                delete_failure = False
                issue.cycle()
                second = wait(first)
                assert not txt and request(token) == second
                issue.cycle()
                assert orders == 3
                subprocess.check_call(["node", "tls.mjs", "probe"])
                with socket.create_connection(("127.0.0.1", port), 3) as s:
                    s.sendall(b"GET /health HTTP/1.0\r\n\r\n")
                    try:
                        assert not s.recv(100).startswith(b"HTTP/")
                    except ConnectionResetError:
                        pass
                proc.terminate()
                proc.wait()
                proc = start()
                assert wait() == second and request(token) == second
                proc.terminate()
                proc.wait()
                issue.BUNDLE.write_text("{}")
                proc = start()
                assert wait() == first
                logs = io.StringIO()
                with patch.object(issue, "cycle", side_effect=OSError("secret-marker")), \
                     patch.object(time, "sleep", side_effect=[None, KeyboardInterrupt]) as pause, \
                     redirect_stdout(logs):
                    try:
                        issue.main()
                    except KeyboardInterrupt:
                        pass
                    assert [c.args[0] for c in pause.call_args_list] == [900, 1800]
                    assert "secret-marker" not in logs.getvalue()
                print("PASS issuance, cleanup, failure, hot rotation, auth, no HTTP, restart")
            finally:
                proc.terminate()
                proc.wait()
                daemon.shutdown()
