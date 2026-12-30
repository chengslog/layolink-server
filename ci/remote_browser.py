"""Real Chromium WebAuthn with an isolated, strictly verified loopback TLS transport."""
import contextlib
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import traceback
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright
from fixture_tls import VerifiedOrigin, chromium_options


class Fixture:
    def __init__(self, directory, process):
        self.directory = directory
        self.process = process
        self.requests = []
        self.errors = []
        self.generation = -1
        self.reopen()

    def reopen(self):
        if self.generation >= 0:
            (self.directory / f"restart-{self.generation}").touch()
        self.generation += 1
        path = self.directory / f"fixture-{self.generation}.json"
        end = time.monotonic() + 60
        while not path.exists():
            assert self.process.poll() is None and time.monotonic() < end, "fixture startup"
            time.sleep(0.1)
        self.info = json.loads(path.read_text(encoding="utf-8"))
        self.lan = "https://" + self.info["lan"]
        self.remote = "https://" + self.info["remote"]
        assert self.info["remote"] == "console.example.test:20443"
        assert set(self.info["ips"]) == set(self.info["roots"]) == {self.info["lan"], self.info["remote"]}
        self.trust = {host: VerifiedOrigin(host, self.info["ips"][host], ca)
                      for host, ca in self.info["roots"].items()}

    def assert_closed(self):
        try:
            with self.trust[self.info["remote"]].connect():
                raise AssertionError("management TLS is still available")
        except ssl.SSLError as e:
            assert not isinstance(e, ssl.SSLCertVerificationError), "should reject the handshake"

    def transport(self, route):
        # In this throwaway Playwright profile the browser retains the real
        # URL, origin, cookies and authenticator. Verify the ephemeral trust
        # root and hostname for every HTTPS exchange without installing a CA.
        req = route.request
        target = urlsplit(req.url)
        if target.scheme != "https" or target.netloc not in self.trust:
            self.errors.append("unexpected URL")
            route.abort()
            return
        try:
            headers = req.all_headers()
            cookies = {item.split("=")[0].strip() for item in headers.get("cookie", "").split(";")}
            if target.netloc == self.info["remote"]:
                assert "__Host-layolink" not in cookies
            else:
                assert not cookies.intersection({"__Host-layolink-remote", "__Host-layolink-challenge"})
            if req.method == "POST":
                assert headers.get("origin") == "https://" + target.netloc
            if os.getenv("LAYOLINK_NATIVE_TLS") and target.netloc == self.info["remote"]:
                self.requests.append((target.hostname, req.method, target.path, "native"))
                return route.continue_()
            response = self.trust[target.netloc].request(req)
            data = response["body"]
            self.requests.append((target.hostname, req.method, target.path, response["status"]))
            if target.netloc == self.info["remote"] and target.path == "/api/status" and response["status"] == 200:
                status = json.loads(data)
                assert not {"ports", "storage", "apps", "certificate", "schedule", "webdav"}.intersection(status)
                assert all(set(d) <= {"id", "role", "presence", "last", "revoked"} for d in status["devices"])
                assert self.info["password"].encode() not in data
            route.fulfill(**response)
        except Exception as e:
            self.errors.append((type(e).__name__, target.path))
            route.abort()


@contextlib.contextmanager
def isolated():
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        command = ([os.environ["GO_SERVER"], "-test.run=^TestRemoteBrowserHost$", "-test.timeout=8m"]
                   if os.getenv("GO_SERVER") else ["go", "test", "-count=1", "-timeout", "8m", "-run", "^TestRemoteBrowserHost$", "."])
        proc = subprocess.Popen(command, env={**os.environ, "LAYOLINK_REMOTE_BROWSER_TEST": tmp},
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            yield Fixture(directory, proc)
        finally:
            (directory / "stop").touch()
            assert proc.wait(timeout=30) == 0, "isolated fixture failed"


def click(page, name):
    page.locator(f'button[data-do="{name}"]:visible').first.click()


def form(page, name):
    return page.locator(f'form[data-form="{name}"]')


def submit(page, form_name, confirm=False, **inputs):
    el = form(page, form_name)
    for field, value in inputs.items():
        el.locator(f'input[name="{field}"]').fill(value)
    if confirm:
        el.locator('input[name="confirmed"]').check()
    el.locator('[type="submit"]').click()


def capture(page, name):
    page.wait_for_function("() => [...document.images].every(img => img.complete && img.naturalWidth>0)")
    assert page.evaluate("""() => document.documentElement.scrollWidth <= innerWidth+1 &&
      !document.querySelector('#once, #compare-once') &&
      ![...document.querySelectorAll('input[type=password],input[name=code]')].some(e=>e.value)"""), name
    if os.getenv("REMOTE_SHOTS"):
        page.locator("#toast").wait_for(state="hidden")
        dest = Path(os.environ["REMOTE_SHOTS"])
        dest.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=dest / (name + ".png"), animations="disabled")


def set_theme(page, mode, accent):
    trigger = page.locator(".ds-theme-trigger")
    trigger.click()
    expect(trigger).to_have_attribute("aria-expanded", "true")
    page.locator(f'[data-set-theme="{mode}"]').click()
    page.locator(f'[data-accent-choice="{accent}"]').click()
    expect(trigger).to_be_focused()
    expect(page.locator("html")).to_have_attribute("data-theme", mode)
    expect(page.locator("html")).to_have_attribute("data-accent", accent)
    expect(page.locator("html")).to_have_attribute("data-theme-save", "saved")


def post_status(page, cmd, data=None):
    return page.evaluate("""async ([cmd,body])=>{
    const res=await fetch('/api/'+cmd,{method:'POST',headers:{'Content-Type':'application/json','X-LayoLink':'1','X-CSRF':csrf},body:JSON.stringify(body)})
    return res.status
    }""", [cmd, data or {}])


def exercise(b, f):
    password = f.info["password"]
    ctx = b.new_context(viewport={"width": 1366, "height": 920}, service_workers="block",
                        locale="zh-CN", timezone_id="Asia/Shanghai")
    ctx.route("**/*", f.transport)
    ctx.on("weberror", lambda error: f.errors.append(("page", type(error.error).__name__)))
    ctx.set_default_timeout(9000)
    lan = ctx.new_page()
    edge = ctx.new_page()
    cdp = ctx.new_cdp_session(edge)
    cdp.send("WebAuthn.enable")
    authenticator = cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
        "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
        "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True
    }})["authenticatorId"]

    def local_login():
        lan.goto(f.lan)
        submit(lan, "login", password=password)
        expect(lan.locator("#title")).to_have_text("概览")
        click(lan, "security")
        click(lan, "remote")
        expect(lan.locator("#title")).to_have_text("远程管理")

    def remote_login():
        submit(edge, "remote-login", password=password)
        expect(edge.locator(".remote-layout")).to_be_visible()
        expect(edge.locator("#title")).to_have_text("概览")
        assert edge.evaluate("isSecureContext && navigator.credentials != null")
        cookies = ctx.cookies([f.remote])
        active = [c for c in cookies if c["name"] == "__Host-layolink-remote"]
        assert len(active) == 1 and active[0]["httpOnly"] and active[0]["secure"]
        assert active[0]["sameSite"] == "Strict" and active[0]["domain"] == "console.example.test"
        assert not edge.evaluate("document.cookie")
        assert edge.evaluate("sessionStorage.length===0 && Object.keys(localStorage).every(k=>k==='layods:appearance:layolink-server')")

    def refresh_lan():
        with lan.expect_response(lambda res: res.url.endswith("/api/status")):
            click(lan, "refresh")
        expect(lan.locator('[data-do="refresh"][aria-busy=true]')).to_have_count(0)

    f.assert_closed()
    local_login()
    capture(lan, "01-local-opt-in")
    click(lan, "remote-preview")
    submit(lan, "remote-preview", subdomain="reserved", password=password)
    expect(lan.locator("dialog .field-error")).to_be_visible()
    capture(lan, "02-conflict")
    submit(lan, "remote-preview", subdomain="console", password=password)
    expect(form(lan, "remote-enable")).to_contain_text(f.info["remote"])
    capture(lan, "03-preview")
    f.assert_closed()
    submit(lan, "remote-enable", confirm=True)
    expect(lan.locator('[data-do="remote-pair"]')).to_be_visible(timeout=25000)
    capture(lan, "04-ready")
    print("PASS LAN opt-in, conflicting record rejected, read-only preview, simulated CNAME/ACME and dedicated HTTPS", flush=True)

    edge.goto(f.remote)
    expect(form(edge, "remote-login")).to_be_visible()
    assert edge.evaluate("isSecureContext && !!PublicKeyCredential")
    capture(edge, "05-remote-login")
    for cmd in ("claim", "reset", "login", "remote", "restore", "register"):
        assert post_status(edge, cmd) == 403
    assert post_status(edge, "status") == 401
    assert post_status(edge, "login-options", {"password": password}) == 401
    click(lan, "remote-pair")
    submit(lan, "remote-pair", password=password, **{"name": "测试通行密钥"})
    code = lan.locator("#pair-once #once").text_content()
    assert len(code) == 24
    click(lan, "remote-progress")
    click(edge, "remote-register")
    expect(form(edge, "remote-register")).to_be_visible()
    capture(edge, "06-register")
    submit(edge, "remote-register", code=code)
    compare = edge.locator("#compare-once").text_content()
    assert len(compare) == 8
    assert post_status(edge, "registration-options", {"code": code}) == 401
    assert post_status(edge, "login-options", {"password": password}) == 401
    assert post_status(edge, "status") == 401
    refresh_lan()
    expect(lan.locator('[data-do="remote-approve"]')).to_be_visible()
    assert compare not in lan.content() and code not in lan.content()
    capture(lan, "07-pending-approval")
    click(lan, "remote-approve")
    submit(lan, "remote-approve", confirm=True, code=compare)
    expect(lan.locator('[data-do="remote-revokeKey:0"]')).to_be_visible()
    credentials = cdp.send("WebAuthn.getCredentials", {"authenticatorId": authenticator})["credentials"]
    assert len(credentials) == 1 and credentials[0]["rpId"] == "console.example.test"
    click(edge, "remote-login")
    assert post_status(edge, "login-options", {"password": password}) == 200
    assert post_status(edge, "status") == 401
    assert post_status(edge, "login-finish") == 401
    assert post_status(edge, "login-finish") == 401
    remote_login()
    print("PASS Chromium CTAP2 registration, approval, denied incomplete/replayed challenges, password + user-verified assertion, scoped cookie", flush=True)
    capture(edge, "08-overview")
    for cmd in ("claim", "reset", "register", "configure", "remote", "password", "services", "ports", "restore", "github"):
        assert post_status(edge, cmd) == 403
    click(edge, "devices")
    click(edge, "remote-revoke:0")
    submit(edge, "remote-revoke", confirm=True)
    expect(edge.locator("#view")).to_contain_text("已撤销")
    click(edge, "services")
    click(edge, "remote-disableService:0")
    submit(edge, "remote-disableService", confirm=True)
    expect(edge.locator("#view")).to_contain_text("已停用")
    set_theme(edge, "dark", "cobalt")
    edge.set_viewport_size({"width": 390, "height": 844})
    click(edge, "security")
    expect(edge.locator(".remote-audit")).to_contain_text("远程登录")
    capture(edge, "09-mobile-security")
    refresh_lan()
    expect(lan.locator(".remote-audit")).to_contain_text("撤销同步设备")
    expect(lan.locator(".remote-audit")).to_contain_text("停用服务转发")
    capture(lan, "10-local-audit")
    click(lan, "remote-logoutSession:0")
    submit(lan, "remote-logoutSession", confirm=True)
    expect(lan.locator('[data-do="remote-logoutSession:0"]')).to_have_count(0)
    assert post_status(edge, "status") == 401
    edge.reload()
    expect(form(edge, "remote-login")).to_be_visible()
    expect(edge.locator("html")).to_have_attribute("data-theme", "dark")
    expect(edge.locator("html")).to_have_attribute("data-theme-save", "restored")
    capture(edge, "11-mobile-login")
    # A real credential and the correct password still cannot establish a
    # session when the authenticator omits presence or user verification.
    for flag in ("isBadUV", "isBadUP"):
        cdp.send("WebAuthn.setResponseOverrideBits", {"authenticatorId": authenticator, flag: True})
        with edge.expect_response(f.remote + "/api/login-finish") as denied:
            submit(edge, "remote-login", password=password)
        assert denied.value.status == 401
        assert post_status(edge, "status") == 401
        expect(form(edge, "remote-login")).to_be_visible()
    cdp.send("WebAuthn.setResponseOverrideBits", {"authenticatorId": authenticator})
    print("PASS WebAuthn denied missing user verification and missing presence", flush=True)
    remote_login()
    capture(edge, "12-mobile-overview")
    edge.evaluate("csrf='wrong'")
    assert post_status(edge, "status") == 403
    assert post_status(edge, "status") == 401
    edge.reload()
    remote_login()
    print("PASS restricted operations, synchronized audit, forced sign-out and mobile persisted theme", flush=True)
    f.reopen()
    assert post_status(edge, "status") == 401
    edge.reload()
    remote_login()
    local_login()
    expect(lan.locator(".remote-audit")).to_contain_text("强制退出会话")
    click(lan, "remote-revokeKey:0")
    submit(lan, "remote-revokeKey", confirm=True)
    expect(lan.locator('[data-do="remote-revokeKey:0"]')).to_have_count(0)
    assert post_status(edge, "status") == 401
    assert post_status(edge, "login-options", {"password": password}) == 401
    # The background refresh must discard the signed-in view. Observe it
    # before shutting down TLS, so a broken transport cannot mask revocation.
    edge.bring_to_front()
    expect(form(edge, "remote-login")).to_be_visible(timeout=16000)
    expect(edge.locator(".remote-layout")).to_have_count(0)
    assert edge.evaluate("!state && !csrf")
    edge.close()
    click(lan, "remote-disable")
    submit(lan, "remote-disable", confirm=True)
    expect(lan.locator('[data-do="remote-preview"]')).to_be_visible()
    f.assert_closed()
    f.reopen()
    f.assert_closed()
    local_login()
    expect(lan.locator('[data-do="remote-preview"]')).to_be_visible()
    expect(lan.locator(".remote-audit")).to_contain_text("停用远程管理")
    assert not f.errors
    if os.getenv("LAYOLINK_NATIVE_TLS"):
        assert any(x[-1] == "native" for x in f.requests)
        print("PASS native Chromium TLS with an isolated NSS profile and no trust exceptions")
    print("PASS restart requires fresh MFA, persistent approved key and history, revocation, disable, closed after second restart", flush=True)
    print("PASS", len(f.requests), "loopback HTTPS requests, TLS 1.3 with verified private roots and SANs, Chromium", b.version)
    ctx.close()


def main():
    with isolated() as f, sync_playwright() as p:
        host = f.info["remote"]
        options = chromium_options(f.directory, urlsplit(f.remote).hostname, f.info["ips"][host], f.info["roots"][host])
        exe = os.getenv("CHROME_BIN") or shutil.which("google-chrome") or shutil.which("chromium")
        with p.chromium.launch(executable_path=exe, **options) as browser:
            try:
                exercise(browser, f)
            except Exception as exc:
                # Do not include input values, ceremony material, or authenticated responses in CI logs.
                print("FAILED", type(exc).__name__, [(x.name, x.lineno) for x in traceback.extract_tb(exc.__traceback__)
                                                      if x.filename == __file__], f.errors, f.requests[-8:], flush=True)
                return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
