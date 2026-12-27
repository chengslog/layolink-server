"""Fresh authenticated :latest pull, one real container and a real browser."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import traceback

from playwright.sync_api import expect, sync_playwright

IMAGE = "ghcr.io/chengslog/layolink-server:latest"
PROJECT = "ll-fresh-" + secrets.token_hex(5)
ADDRESS = "192.168.211.10"
NETWORK = PROJECT + "-internal"


def docker(*args, check=True):
    result = subprocess.run(["docker", *args], capture_output=True, text=True)
    if check:
        result.check_returncode()
    return result.stdout.strip()


def compose(*args, check=True):
    return docker("compose", "-p", PROJECT, "-f", "compose.yaml", "-f", "ci/latest.yaml",
                  *args, check=check)


def wait_for_claim(container):
    for _ in range(45):
        info = subprocess.run(["docker", "logs", container], capture_output=True, text=True, check=True)
        logs = info.stdout + info.stderr
        fp = re.search("SHA-256 ([0-9A-F]{64})", logs)
        code = re.search("一次性认领码 ([0-9A-F]{24})", logs)
        if fp and code:
            return fp.group(1), code.group(1)
        time.sleep(1)
    raise TimeoutError("first claim")


def session_page(page, url, reload=False):
    # Check the actual API result used by this document without logging an
    # authenticated response or looking at a password, cookie or claim code.
    with page.expect_response(url + "/api/session") as result:
        page.reload() if reload else page.goto(url)
    assert result.value.status == 200
    payload = result.value.json()
    assert payload["release"] == os.environ["RELEASE_VERSION"]
    assert payload["version"] == os.environ["IMAGE_REVISION"]


def version_position(page, area):
    selectors = {
        "auth": ".authbox>.release-label",
        "sidebar": "aside .foot .release-label",
        "system": '#view [data-do="about"] .grow small',
    }
    label = page.locator(selectors[area])
    text = "叠应同步 " + os.environ["RELEASE_VERSION"]
    expect(label).to_have_text(text)
    expect(label).to_be_visible()
    expect(page.get_by_text(text, exact=True).filter(visible=True)).to_have_count(1)
    if area != "sidebar":
        label.evaluate("el => el.scrollIntoView({block:'center',behavior:'instant'})")
    assert label.evaluate("""(el, area) => {
        const r = el.getBoundingClientRect()
        const css = getComputedStyle(el)
        const top = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)
        if (!top || !el.contains(top) || r.top < 0 || r.left < 0 || r.right > innerWidth ||
            r.bottom > innerHeight || document.documentElement.scrollWidth > innerWidth ||
            el.scrollWidth > el.clientWidth + 1 || parseFloat(css.fontSize) < 12 ||
            css.color !== 'rgb(82, 82, 91)') return false
        if (area === 'auth' || area === 'sidebar') {
            const previous = el.previousElementSibling
            const p = previous.getBoundingClientRect()
            if (previous.textContent.trim() !== (area === 'auth' ? '仅限局域网管理' : '局域网管理') ||
                r.top < p.bottom - 1 || r.top > p.bottom + 9) return false
        }
        if (area === 'auth') return true
        const exit = document.querySelector((area === 'system' ? '#view' : 'aside')+' [data-do=logout]')
        const btn = exit.getBoundingClientRect()
        if (area === 'system') {
            return btn.top >= r.bottom && r.bottom <= document.querySelector('.tabbar').getBoundingClientRect().top
        }
        return r.right <= btn.left && btn.right <= innerWidth && btn.bottom <= innerHeight &&
            btn.top >= 0 && exit.contains(document.elementFromPoint(btn.left + btn.width / 2, btn.top + btn.height / 2))
    }""", area)


def dashboard_check(page):
    page.set_viewport_size({"width": 1366, "height": 900})
    page.locator('aside [data-do="apps"]').click()
    expect(page.locator("#title")).to_have_text("应用管理")
    expect(page.locator(".ios-release")).to_contain_text("尚未发布 iOS 版本")
    expect(page.locator(".repo-list")).to_contain_text("暂无 GitHub 来源")
    expect(page.locator("form[data-form=app-upload] input[type=file]")).to_be_visible()
    for width in (1366, 390, 320):
        page.set_viewport_size({"width": width, "height": 800})
        add = page.locator('.repo-list button.control[data-do="feed-add"]')
        expect(add).to_be_visible()
        assert add.evaluate("""el => {
            const r = el.getBoundingClientRect()
            const af = getComputedStyle(el, '::after')
            const has = af && af.content && af.content !== 'none' && af.content !== 'normal'
            const hitW = Math.max(r.width, has ? (parseFloat(af.width) || 0) : 0)
            const hitH = Math.max(r.height, has ? (parseFloat(af.height) || 0) : 0)
            const sizeOk = innerWidth <= 760
                ? (Math.round(r.height) === 34 && hitW >= 43.8 && hitH >= 43.8)
                : Math.round(r.height) === 36
            return sizeOk &&
                getComputedStyle(el).borderTopStyle === 'solid' &&
                document.documentElement.scrollWidth <= innerWidth
        }""")
        add.click()
        page.locator('dialog .dialog-actions [data-do="dismiss"]').click()
        expect(page.locator("dialog")).not_to_be_visible()
    page.set_viewport_size({"width": 1366, "height": 900})
    page.locator('aside [data-nav="overview"]').click()
    expect(page.locator("#title")).to_have_text("概览")
    print("PASS embedded iOS dashboard, repo controls, upload and dialog cancellation at 1366/390/320")


def version_navigation(page, url):
    for width, height in ((1280, 760), (820, 550)):
        page.set_viewport_size({"width": width, "height": height})
        nav = page.locator("aside nav [data-nav]")
        assert nav.count() >= 11
        for item in nav.all():
            item.click()
            expect(item).to_have_attribute("aria-current", "page")
            expect(page.locator("body[aria-busy]")).to_have_count(0)
            version_position(page, "sidebar")
        session_page(page, url, True)
        expect(page.locator("#title")).to_have_text("概览")
        version_position(page, "sidebar")
        print("PASS sidebar release and logout across every nav item and reload", width, os.environ["RELEASE_VERSION"])
    for width in (390, 320):
        page.set_viewport_size({"width": width, "height": 680})
        for fresh in (False, True):
            if fresh:
                session_page(page, url, True)
            page.locator('.tabbar [data-nav="system"]').click()
            expect(page.locator("#title")).to_have_text("系统设置")
            version_position(page, "system")
            page.locator('#view [data-do="about"]').click()
            expect(page.locator("#title")).to_have_text("服务信息")
            expect(page.locator("#view")).to_contain_text(os.environ["RELEASE_VERSION"])
            page.locator('#crumb [data-do="back"]').click()
            expect(page.locator("#title")).to_have_text("系统设置")
            version_position(page, "system")
        print("PASS mobile system release, about, return and reload", width, os.environ["RELEASE_VERSION"])
    page.locator('.tabbar [data-nav="overview"]').click()
    expect(page.locator("#title")).to_have_text("概览")


def console_check(container, *, mapped_dav=False, managed=False):
    fp, code = wait_for_claim(container)
    docker("exec", container, "/layolink", "probe-nas-managed" if managed else "probe")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((ADDRESS, 18444), timeout=5) as raw:
        with ctx.wrap_socket(raw) as remote:
            assert hashlib.sha256(remote.getpeercert(True)).hexdigest().upper() == fp
            assert remote.version() == "TLSv1.3"
    url = "https://" + ADDRESS + ":18444"
    with sync_playwright() as p, p.chromium.launch(executable_path="/usr/bin/google-chrome",
            args=["--disable-background-networking", "--no-proxy-server"]) as browser:
        page = browser.new_page(ignore_https_errors=True, locale="zh-CN")
        page.set_default_timeout(12000)
        page.route("**/*", lambda route: route.continue_() if route.request.url.startswith(url + "/") else route.abort())
        if managed:
            session_page(page, url)
            for width in (320, 1280):
                page.set_viewport_size({"width": width, "height": 800})
                version_position(page, "auth")
        else:
            page.goto(url)
        expect(page.get_by_text("认领管理后台", exact=True)).to_be_visible()
        password = secrets.token_urlsafe(28)
        page.locator('input[name="code"]').fill(code)
        page.locator('input[name="password"]').fill(password)
        page.locator('input[name="repeat"]').fill(password)
        # Separate transport, recovery dialog and status refresh failures.
        # Never log request bodies, response bodies, credentials or the DOM.
        with page.expect_response(url + "/api/claim") as claim:
            page.get_by_role("button", name="认领并登录", exact=True).click()
        print("Claim HTTP status", claim.value.status)
        assert claim.value.status == 200
        recovery = page.locator("#once")
        expect(recovery).to_be_visible()
        assert len(recovery.text_content()) == 48
        expect(page.locator("body[aria-busy]")).to_have_count(0)
        page.get_by_role("button", name="已保存", exact=True).click()
        expect(recovery).to_have_count(0)
        expect(page.locator("#title")).to_have_text("概览")
        if managed:
            dashboard_check(page)
            version_navigation(page, url)
        # The historical verification-only image predates the overview footer.
        if os.environ["IMAGE_REVISION"] == os.environ["GITHUB_SHA"]:
            footer = page.locator("#view footer.server-version")
            for width in (320, 1280):
                page.set_viewport_size({"width": width, "height": 800})
                expect(footer).to_have_text("服务端版本 " + os.environ["RELEASE_VERSION"])
                expect(footer).to_be_visible()
                footer.scroll_into_view_if_needed()
                assert footer.evaluate("""el => {
                    const r = el.getBoundingClientRect()
                    const nav = document.querySelector('.tabbar')
                    return r.left >= 0 && r.right <= innerWidth && r.top >= 0 &&
                        r.bottom <= (nav.offsetHeight ? nav.getBoundingClientRect().top : innerHeight)
                }""")
                print("PASS overview footer", width, os.environ["RELEASE_VERSION"], os.environ["IMAGE_REVISION"])
        page.locator('button[data-do="about"]:visible').first.click()
        expect(page.locator("#view")).to_contain_text(os.environ["RELEASE_VERSION"])
        expect(page.get_by_text(os.environ["IMAGE_REVISION"][:12], exact=True)).to_be_visible()
        page.locator('button[data-do="cert"]:visible').first.click()
        expect(page.locator("#title")).to_have_text("域名与证书")
        page.locator('button[data-do="config"]:visible').first.click()
        assert not page.locator('input[name="accepted"]').is_checked()
        expect(page.locator('input[name="password"]')).to_have_count(0)
        page.locator('button[data-do="services"]:visible').first.click()
        expect(page.locator("#view")).to_contain_text("服务转发")
        expect(page.locator("#view")).to_contain_text("叠应同步")
        expect(page.locator('[data-nav="webdav"]')).to_have_count(0)
        legacy = page.locator('[data-do="legacy"]')
        if mapped_dav:
            expect(legacy).to_be_visible()
            expect(legacy).to_contain_text("18445")
            expect(legacy).to_contain_text("未启用")
        else:
            expect(legacy).to_have_count(0)
        assert not page.locator('input[type="password"]').count()
        page.locator('button[data-do="logout"]:visible').first.click()
        expect(page.get_by_text("欢迎回来", exact=True)).to_be_visible()
        if managed:
            for width in (1280, 320):
                page.set_viewport_size({"width": width, "height": 720})
                session_page(page, url, True)
                expect(page.get_by_text("欢迎回来", exact=True)).to_be_visible()
                version_position(page, "auth")
                page.locator('[data-do="reset"]').click()
                version_position(page, "auth")
                page.locator('[data-do="login"]').click()
                version_position(page, "auth")
            page.locator('input[name="password"]').fill(password)
            page.get_by_role("button", name="登录", exact=True).click()
            expect(page.locator("#title")).to_have_text("概览")
            page.locator('.tabbar [data-nav="system"]').click()
            version_position(page, "system")
            page.locator('#view [data-do="logout"]').click()
            expect(page.get_by_text("欢迎回来", exact=True)).to_be_visible()
            print("PASS API release on claim, login, reset and mobile login/logout", os.environ["RELEASE_VERSION"], os.environ["IMAGE_REVISION"])
    print("PASS clean Compose startup, TLS fingerprint, Chromium administrator claim, version, session reuse, WebDAV off by default and logout")


def managed_check():
    # Empty project: let Docker create exactly the four short-bind roots.
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp) / "ll-acl-managed-latest"
        root.mkdir()
        sources = [root / n for n in ("data", "private", "Apps", "backups")]
        assert not any(p.exists() for p in sources)
        override = root / "override.yaml"
        override.write_text("services:\n  layolink:" + Path("ci/latest.yaml").read_text().split("  layolink:", 1)[1]
                            .replace("ghcr.io/chengslog/layolink-server:latest", IMAGE))
        def dc(*args):
            return docker("compose", "--project-directory", root, "-p", PROJECT, "-f",
                          Path("compose.managed-new.yaml").resolve(), "-f", override, *args)
        try:
            dc("up", "-d", "--no-build", "--pull", "never")
            cid, = dc("ps", "-aq").splitlines()
            obj = json.loads(docker("inspect", cid))[0]
            assert obj["Image"] == docker("image", "inspect", "--format", "{{.Id}}", IMAGE)
            assert not obj["HostConfig"]["Privileged"] and not obj["HostConfig"]["PortBindings"]
            assert obj["HostConfig"]["ReadonlyRootfs"] and obj["HostConfig"]["RestartPolicy"]["Name"] == "no"
            assert len(obj["Mounts"]) == 4 and all(m["Type"] == "bind" for m in obj["Mounts"])
            assert {m["Source"] for m in obj["Mounts"]} == {str(p) for p in sources}
            console_check(cid, mapped_dav=True, managed=True)
            for _ in range(50):
                if docker("inspect", "--format", "{{.State.Health.Status}}", cid) == "healthy":
                    break
                time.sleep(1)
            else:
                raise TimeoutError("managed health")
            assert all(p.is_dir() and p.stat().st_uid == (0 if i<2 else 1000) and p.stat().st_gid==0 and
                       p.stat().st_mode & 0o7777 == 0o755 for i,p in enumerate(sources))
            print("PASS fresh managed single service, automatic optional owners, four Docker-created roots, claim, cert, health and footer", IMAGE, os.environ["RELEASE_VERSION"])
        finally:
            dc("down")
            subprocess.run(["sudo","-n","chown","-R","--no-dereference",f"{os.getuid()}:{os.getgid()}",root],check=True)


def verify():
    assert os.getenv("GITHUB_ACTIONS") == "true"
    assert "GH_TOKEN" not in os.environ and "DOCKER_CONFIG" not in os.environ
    os.environ.update(CHECK_NET=NETWORK, CHECK_IP=ADDRESS)
    # The isolated runner uses an internal subnet, with no host port publication.
    docker("network", "create", "--internal", "--subnet", "192.168.211.0/24", NETWORK)
    try:
        assert json.loads(docker("network", "inspect", NETWORK))[0]["Internal"]
        spec = json.loads(compose("config", "--format", "json"))["services"]
        assert set(spec) == {"layolink", "directory-init"} and all(s["image"] == IMAGE for s in spec.values())
        assert not spec["layolink"].get("ports") and not spec["layolink"].get("build")
        compose("up", "-d", "--no-build", "--pull", "never")
        container, = compose("ps", "-aq", "layolink").splitlines()
        init = json.loads(docker("inspect", compose("ps", "-aq", "directory-init")))[0]
        detail = json.loads(docker("inspect", container))[0]
        assert init["State"]["Status"] == "exited" and init["State"]["ExitCode"] == 0
        assert init["Image"] == detail["Image"] and init["State"]["FinishedAt"] <= detail["State"]["StartedAt"]
        assert detail["Config"]["User"] == "1000:1000"
        assert detail["Config"]["Entrypoint"] == ["/layolink"]
        assert detail["Image"] == docker("image", "inspect", "--format", "{{.Id}}", IMAGE)
        assert not detail["HostConfig"]["PortBindings"] and detail["HostConfig"]["ReadonlyRootfs"]
        assert list(detail["NetworkSettings"]["Networks"]) == [NETWORK]
        assert detail["NetworkSettings"]["Networks"][NETWORK]["IPAddress"] == ADDRESS
        assert {mount["Destination"] for mount in detail["Mounts"] if mount["Type"] == "volume"} == {"/data", "/private"}
        console_check(container)
        assert len(compose("ps", "-q").splitlines()) == 1
        if os.environ["IMAGE_REVISION"] == os.environ["GITHUB_SHA"]:
            compose("down", "-v")
            with tempfile.TemporaryDirectory() as folder:
                from acl import invoke as acl_fixture
                folder = str(Path(folder) / "ll-acl-latest")
                Path(folder).mkdir()
                subprocess.run(["sudo", "-n", "install", "-d", "-m", "0755",
                                folder + "/data", folder + "/private"], check=True)
                acl_fixture(Path(folder), "acl")
                override = Path(folder) / "isolated.yaml"
                override.write_text("services:\n  layolink:" + Path("ci/latest.yaml").read_text().split("  layolink:", 1)[1])
                def bound(*args):
                    return docker("compose", "--project-directory", folder, "-p", PROJECT,
                                  "-f", str(Path("compose.single.yaml").resolve()), "-f", str(override), *args)
                try:
                    bound("up", "-d", "--no-build", "--pull", "never")
                    cid = bound("ps", "-aq", "layolink")
                    assert bound("ps", "-aq").splitlines() == [cid]
                    detail = json.loads(docker("inspect", cid))[0]
                    assert detail["Image"] == docker("image", "inspect", "--format", "{{.Id}}", IMAGE)
                    assert not detail["HostConfig"]["PortBindings"]
                    assert {m["Source"] for m in detail["Mounts"]} == {
                        str(Path(folder) / key) for key in ("Apps", "backups", "data", "private")}
                    console_check(cid, mapped_dav=True)
                    print("PASS fresh single-service ACL bind template :latest with embedded overview version")
                finally:
                    bound("down")
                    subprocess.run(["sudo", "-n", "chown", "-R", f"{os.getuid()}:{os.getgid()}", folder], check=True)
            managed_check()
    finally:
        compose("down", "-v", "--remove-orphans", check=False)
        docker("network", "rm", NETWORK)


if __name__ == "__main__":
    try:
        verify()
    except Exception as err:
        frames = [f.lineno for f in traceback.extract_tb(err.__traceback__) if f.filename == __file__]
        print("Fresh :latest check failed", type(err).__name__, frames)
        sys.exit(1)
