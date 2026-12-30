"""A per-fixture HTTPS client for Playwright. Never alter machine trust or DNS."""
import http.client
import socket
import ssl
from urllib.parse import urlsplit


class VerifiedOrigin:
    def __init__(self, authority, listener, pem):
        host, port = listener.split(":")
        assert host == "127.0.0.1"
        self.listener = (host, int(port))
        self.authority = authority
        self.trust = ssl.create_default_context(cadata=pem)
        self.trust.minimum_version = ssl.TLSVersion.TLSv1_3
        assert self.trust.check_hostname and self.trust.verify_mode == ssl.CERT_REQUIRED

    def connect(self):
        target = urlsplit("https://" + self.authority)
        sock = self.trust.wrap_socket(socket.create_connection(self.listener, 30), server_hostname=target.hostname)
        assert sock.version() == "TLSv1.3" and sock.getpeercert()
        return sock

    def request(self, req, extra=None):
        target = urlsplit(req.url)
        assert target.scheme == "https" and target.netloc == self.authority and not target.username
        headers = {k: v for k, v in req.all_headers().items() if not k.startswith(":")}
        assert headers.get("host", target.netloc) == target.netloc
        client = http.client.HTTPSConnection(target.hostname, target.port, context=self.trust, timeout=30)
        try:
            client.sock = self.connect()
            url = target.path + ("?" + target.query if target.query else "")
            client.request(req.method, url, body=req.post_data_buffer, headers={**headers, **(extra or {})})
            res = client.getresponse()
            result = {}
            for key, val in res.getheaders():
                if key.lower() in ("content-length", "transfer-encoding", "connection"):
                    continue
                result[key] = result[key] + "\n" + val if key in result else val
            return dict(status=res.status, headers=result, body=res.read())
        finally:
            client.close()

    def serve(self, route):
        if route.request.url.startswith("https://" + self.authority + "/"):
            route.fulfill(**self.request(route.request))
        else:
            route.abort()


def lan_origin(info):
    host = urlsplit(info["url"]).netloc
    return VerifiedOrigin(host, host, info["lanPEM"])


def chromium_options(directory, name, listener, ca):
    """Linux CI uses Chrome's own TLS stack and an isolated temporary NSS DB."""
    import os
    import subprocess
    import sys

    args = ["--disable-background-networking", "--no-proxy-server"]
    if not os.getenv("LAYOLINK_NATIVE_TLS"):
        return {"args": args + ["--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"]}
    assert sys.platform == "linux" and listener.startswith("127.0.0.1:") and name.endswith(".example.test")
    home = directory / "browser-home"
    db = home / ".local/share/pki/nssdb"
    db.mkdir(parents=True)
    pem = home / "fixture.pem"
    pem.write_text(ca, encoding="ascii")
    tool = ["certutil", "-d", "sql:" + str(db)]
    subprocess.run(tool + ["-N", "--empty-password"], check=True)
    subprocess.run(tool + ["-A", "-t", "C,,", "-n", "Temporary test issuer", "-i", str(pem)], check=True)
    args.append(f"--host-resolver-rules=MAP {name} {listener}, MAP * ~NOTFOUND")
    return {"args": args, "env": {**os.environ, "HOME": str(home), "XDG_DATA_HOME": str(home / ".local/share")}}
