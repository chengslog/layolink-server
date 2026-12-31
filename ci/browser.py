"""End-to-end console acceptance with synthetic devices and loopback-only fixtures."""
import contextlib
import http.server
import threading
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import traceback
from urllib.parse import urlparse

from playwright.sync_api import expect, sync_playwright
from fixture_tls import VerifiedOrigin, chromium_options, lan_origin


@contextlib.contextmanager
def dav_site(info):
    name = "webdav.example.test:18443"
    if os.getenv("LAYOLINK_NATIVE_TLS"):
        yield "https://" + name
        return
    # Request interception runs before Chromium emits Sec-Fetch-Site. For
    # desktop hosts without isolated NSS, receive the actual navigation on a
    # disposable loopback socket. Verify every upstream HTTPS connection.
    dav = VerifiedOrigin(name, "127.0.0.1:" + str(info["port"]), info["ca"])

    class Index(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.headers.get("Host") != authority or not self.path.startswith("/"):
                return self.send_error(400)
            client = http.client.HTTPSConnection("webdav.example.test", 18443, context=dav.trust, timeout=10)
            try:
                client.sock = dav.connect()
                headers = {k: v for k, v in self.headers.items() if k.lower() != "host"}
                client.request("GET", self.path, headers=headers)
                response = client.getresponse()
                self.send_response(response.status)
                for k, v in response.getheaders():
                    if k.lower() not in ("transfer-encoding", "connection", "content-length"):
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(response.read())
            finally:
                client.close()

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Index) as server:
        authority = "127.0.0.1:" + str(server.server_port)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield "http://" + authority
        finally:
            server.shutdown()
            worker.join()


def dav_navigation(browser, info):
    with dav_site(info) as base, browser.new_context(service_workers="block", http_credentials={
        "origin": base, "username": "client", "password": "fixture-only",
    }) as ctx:
        page = ctx.new_page()
        page.set_default_timeout(10000)
        assert page.goto(base + "/").status == 200
        for label, path in [("share", "/share/"), ("nested", "/share/%E4%B8%AD%E6%96%87%20%E7%A9%BA%E6%A0%BC/")]:
            with page.expect_response(base + path) as nav:
                page.get_by_role("link", name=label).click()
            assert nav.value.status == 200
            assert nav.value.request.header_value("sec-fetch-site") == "same-origin"
            expect(page).to_have_title("Index")
        assert page.goto(base + path).status == 200
        page.route("https://outside.invalid/", lambda route: route.fulfill(
            content_type="text/html", body=f'<a href="{base}/share/">external</a>'))
        page.goto("https://outside.invalid/")
        page.unroute("https://outside.invalid/")
        with page.expect_response(base + "/share/") as blocked:
            page.get_by_role("link", name="external").click()
        assert blocked.value.request.header_value("sec-fetch-site") == "cross-site"
        assert blocked.value.status == 403
        print("PASS WebDAV authenticated directory clicks, Unicode, direct navigation and cross-site rejection")


def exercise(browser, info, directory, screenshots):
    url = info["url"]
    password = secrets.token_urlsafe(22)
    passphrase = secrets.token_urlsafe(21)
    hostname = "sync.example.test"
    private = ssl.create_default_context(cadata=info["ca"])
    lan = lan_origin(info)
    with lan.connect() as conn:
        assert hashlib.sha256(conn.getpeercert(True)).hexdigest().upper() == info["fingerprint"]
    ctx = browser.new_context(viewport={"width": 1440, "height": 980},
                              locale="zh-CN", accept_downloads=True, service_workers="block")
    page = ctx.new_page()
    page.set_default_timeout(10000)
    errors = []
    page.on("response", lambda res: print("Management API returned", res.status, urlparse(res.url).path)
            if res.url.startswith(url + "/api/") and res.status >= 400 else None)
    page.on("pageerror", lambda e: errors.append(type(e).__name__))
    offline = False

    def verified(route):
        if offline:
            return route.abort("internetdisconnected")
        if route.request.url.startswith("blob:"):
            return route.continue_()
        lan.serve(route)

    page.route("**/*", verified)

    def choose(field_id, value):
        page.locator(f"#{field_id}-control").click()
        page.locator(f'#{field_id}-list [role="option"][data-value="{value}"]').click()
        expect(page.locator("#" + field_id)).to_have_value(value)

    def field(name):
        return page.locator(f'input[name="{name}"]:visible').last

    def button(label):
        return page.get_by_role("button", name=label, exact=True).filter(visible=True).last

    def act(name):
        expect(page.locator("body[aria-busy]")).to_have_count(0)
        page.locator(f'[data-do="{name}"]:visible').first.click()

    def check_edges():
        # Full-width sections share both gutters. The two overview columns,
        # the login panel and dialogs intentionally have their own geometry.
        assert page.evaluate("""() => {
            const view = document.querySelector('#view')
            const {left,right,width} = view.getBoundingClientRect()
            const content = view.parentElement, style = getComputedStyle(content)
            const interior = content.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight)
            const rows = view.querySelectorAll(':scope > :is(.card,.help,.stack,.grid), .stack > :is(.card,.help), .service-form > .card, #cert-status > .card')
            return Math.abs(interior - width) <= 1 && [...rows].every(row => {
                const rect = row.getBoundingClientRect()
                return !rect.width || (Math.abs(rect.left - left) <= 1 && Math.abs(rect.right - right) <= 1)
            })
        }"""), "inconsistent card gutters"

    def shot(name):
        if page.locator("#view").count():
            check_edges()
        if screenshots:
            assert not page.locator("#once").count()
            assert not page.locator('input[type=password]').evaluate_all("els=>els.some(el=>el.value)")
            page.locator("#toast").wait_for(state="hidden")
            page.screenshot(path=str(screenshots / f"{name}.png"), full_page=False, animations="disabled")

    def rpc(path, token="", body=None, expected=200, method="POST"):
        with socket.create_connection(("127.0.0.1", info["port"]), 3) as s:
            with private.wrap_socket(s, server_hostname=hostname) as sock:
                data = json.dumps(body or {}, separators=(",", ":")).encode()
                headers = f"{method} {path} HTTP/1.1\r\nHost: {hostname}\r\nContent-Type: application/json\r\n"
                if token:
                    headers += "Authorization: Bearer " + token + "\r\n"
                sock.sendall((headers + f"Content-Length: {len(data)}\r\nConnection: close\r\n\r\n").encode() + data)
                res = http.client.HTTPResponse(sock)
                res.begin()
                assert res.status == expected, (path, res.status)
                return json.loads(res.read())

    page.goto(url)
    expect(page.get_by_text("认领管理后台", exact=True)).to_be_visible()
    expect(page.locator(".joinBrand img")).to_have_attribute("src", "/logo-vertical.svg?v=2")
    page.wait_for_function("document.querySelector('.joinBrand img')?.naturalWidth===671")
    assert page.locator(".joinBrand img").evaluate("e=>e.naturalHeight===938")
    shot("01-claim")
    with socket.create_connection(("127.0.0.1", info["port"]), 3) as s:
        s.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        try:
            assert b"200 OK" not in s.recv(400)
        except ConnectionResetError:
            pass
    field("code").fill(info["code"])
    field("password").fill(password)
    field("repeat").fill(password)
    button("认领并登录").click()
    expect(page.locator("#once")).to_be_visible()
    recovery = page.locator("#once").text_content()
    assert len(recovery) == 48
    button("已保存").click()
    expect(page.locator("#title")).to_have_text("概览")
    expect(page.locator(".brand img")).to_have_attribute("src", "/logo-horizontal.svg?v=2")
    page.wait_for_function("document.querySelector('.brand img')?.naturalWidth===1502")
    assert page.locator(".brand img").evaluate("e=>e.naturalHeight===744")
    assert page.locator("aside").bounding_box()["width"] == 232
    assert page.locator("aside").evaluate("e=>getComputedStyle(e).borderRadius") == "12px"
    assert page.locator(".topbar-surface").evaluate("e=>getComputedStyle(e).borderRadius") == "12px"
    assert page.locator("body").evaluate("e=>getComputedStyle(e).backgroundColor") == "rgb(246, 246, 247)"
    assert page.locator(".welcome button").evaluate("e=>getComputedStyle(e).backgroundColor") == "rgb(17, 24, 39)"
    shot("02-setup")
    act("config")
    field("domain").fill(hostname)
    field("zone").fill("example.test")
    field("access").fill("fake-id-12345")
    field("secret").fill("dummy-password-3456")
    expect(field("password")).to_have_count(0)
    field("accepted").check()
    button("保存并检查证书").click()
    expect(page.locator("#cert-status")).to_contain_text("证书已加载", timeout=20000)
    expect(field("secret")).to_have_count(0)
    assert "fake-id-12345" not in page.content()
    shot("03-certificate")
    assert rpc("/health", method="GET") == {"ok": True}
    rpc("/api/session", method="GET", expected=404)
    rpc("/v1/init", expected=401)
    act("devices")
    tokens = {}
    for name, role in [("家中电脑", "writer"), ("工作笔记本", "writer"), ("iPhone", "editor")]:
        act("add")
        field("id").fill(name)
        choose("device-role", role)
        expect(field("password")).to_have_count(0)
        button("生成设备令牌").click()
        expect(page.locator("#once")).to_be_visible()
        tokens[name] = page.locator("#once").text_content()
        assert len(tokens[name]) == 64
        button("已保存").click()
        expect(page.get_by_text(name, exact=True)).to_be_visible()
    writer, laptop, phone = tokens.values()
    expect(page.locator('.paired [data-presence="unseen"]')).to_have_count(3)
    state = rpc("/v1/init", writer)
    assert state["writeback"]["multiple"] and not state["view"]
    seed = {"format": 1, "profile": "browser", "direction": "chaoxi-desktop-v1",
            "transfer": "seed", "companyOrder": ["s1"],
            "snapshot": {"schema": 1, "complete": True, "source": "siyuan-export-v1",
                         "zone": "Asia/Shanghai", "day": "2026-12-23", "seq": 1, "feeds": {"market": {}},
                         "things": {"tasks": [{"id": "t1", "order": 0, "title": "测试", "status": "todo"}],
                                    "projects": [], "areas": [], "tags": []},
                         "journal": {"stocks": [{"id": "s1", "name": "模拟", "market": "A", "code": "00001",
                                                 "currency": "CNY", "status": "holding"}],
                                     "entries": [], "articles": [], "plans": []}}}
    initial = {"id": "seed", "seed": seed, "after": 0, "n": 1, "epoch": state["epoch"]}
    assert rpc("/v1/push", writer, initial)["rev"] == 1
    assert rpc("/v1/push", writer, initial)["retry"]
    rpc("/v1/init", phone)
    mobile = {"id": "mobile", "n": 1, "epoch": state["epoch"], "profile": "browser",
              "changes": [{"kind": "tasks", "id": "t1", "base": 1,
                           "value": {"id": "t1", "title": "测试", "status": "done", "order": 0}},
                          {"kind": "entries", "id": "e1", "base": 0,
                           "value": {"id": "e1", "stockId": "s1", "type": "buy", "title": "模拟交易",
                                     "quantity": 2, "price": 4, "date": "2026-12-23", "createdAt": "2026-12-23T01:00:00Z"}}]}
    assert rpc("/v1/push", phone, mobile)["rev"] == 2
    ticket = {"rev": 2, "after": 1, "request": "fixture-reservation"}
    assert rpc("/v1/reserve", laptop, ticket)["state"] == "reserved"
    rpc("/v1/reserve", writer, dict(ticket, request="second"), 409)
    assert rpc("/v1/begin", laptop, ticket)["state"] == "granted"
    act("diagnostics")
    expect(page.get_by_text("等待写回确认", exact=True)).to_be_visible()
    act("about")
    expect(page.locator(".storage-row code")).to_have_text([
        (directory / "data" / "sync.db").as_posix(), (directory / "state").as_posix()])
    expect(page.locator(".storage")).to_contain_text("go_data")
    expect(page.locator(".storage")).to_contain_text("go_private")
    check_edges()
    if os.getenv("RELEASE_VERSION"):
        expect(page.locator("#view")).to_contain_text(os.environ["RELEASE_VERSION"])
        expect(page.get_by_text(os.environ["GITHUB_SHA"][:12], exact=True)).to_be_visible()
    act("diagnostics")
    shot("04-pending")
    after = rpc("/v1/init", writer)["view"]["packet"]
    assert rpc("/v1/confirm", laptop, dict(ticket, afterPacket=after))["state"] == "done"
    act("handoff")
    expect(page.locator("dd").filter(has_text="可用")).to_be_visible()
    act("overview")
    expect(page.locator(".numbers strong").first).to_have_text("2")
    expect(page.locator('.device-row [data-presence="online"]')).to_have_count(3)
    if os.getenv("RELEASE_VERSION"):
        expect(page.locator("#view footer.server-version")).to_have_text("服务端版本 " + os.environ["RELEASE_VERSION"])
    revision = "0123456789abcdef" * 2 + "01234567"
    for tag in (None, "development", "latest"):
        assert page.evaluate("([tag, rev]) => serverVersion(tag, rev)", [tag, revision]) == revision[:12]
    assert page.evaluate("serverVersion('', 'build-123456')") == "build-123456"
    shot("05-overview")

    def size(width=430, height=932):
        page.set_viewport_size({"width": width, "height": height})
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth"), width
        assert page.evaluate(r"""() => [...document.querySelectorAll('.path-preview code, #full-url')]
            .filter(el=>/:\d+\/?$/.test(el.textContent))
            .every(el=>el.querySelector('.url-port')?.getClientRects().length===1)"""), width
        check_edges()
        if width <= 760:
            # A compact painted button must still expand its effective hit area to >= 44x44 via ::after.
            small = page.evaluate("""() => [...document.querySelectorAll('#app button, #app summary')]
                .filter(e => e.checkVisibility() && e.getClientRects().length && e.offsetParent !== null)
                .filter(e => {
                    const r = e.getBoundingClientRect()
                    const af = getComputedStyle(e, '::after')
                    const has = af && af.content && af.content !== 'none' && af.content !== 'normal'
                    const hitW = Math.max(r.width, has ? (parseFloat(af.width) || 0) : 0)
                    const hitH = Math.max(r.height, has ? (parseFloat(af.height) || 0) : 0)
                    const badHit = hitW < 43.8 || hitH < 43.8
                    const badVis = e.matches('button.control') && ![28, 32, 34, 44].some(h => Math.abs(r.height - h) <= 1)
                    return badHit || badVis
                })
                .map(e => e.dataset.do?.split(':')[0] || e.tagName)""")
            assert not small, (width, small)

    def widths():
        for w in (320, 375, 390, 430, 720, 760, 761, 768, 900, 1024, 1041, 1440, 1920):
            size(w, 844)
        size()

    widths()
    shot("06-mobile")
    expect(page.locator('.tabbar [aria-current=page]')).to_have_text("概览")
    # Keep the final row visible above the safe-area-aware bottom tabs.
    size(375, 480)
    page.evaluate("window.scrollTo(0, document.documentElement.scrollHeight)")
    assert page.evaluate("""() => document.querySelector('#view').getBoundingClientRect().bottom <=
        document.querySelector('.tabbar').getBoundingClientRect().top + 1""")
    size()
    for tab, sub in (("devices","device:0"),("devices","handoff"),("services","cert"),
                     ("system","apps"),("system","backup"),("system","security"),("system","diagnostics"),("system","about")):
        act(tab)
        expect(page.locator(".tabbar")).to_be_visible()
        expect(page.locator('.tabbar [aria-current=page]')).to_have_attribute("data-do", tab)
        size(320,640)
        act(sub)
        expect(page.locator(".tabbar")).not_to_be_visible()
        expect(page.locator("#title")).to_be_focused()
        if sub == "apps":
            expect(page.locator("#view")).to_contain_text("./Apps/")
            bundle = page.get_by_text("com.chengslog.chaoxi", exact=True)
            details = page.get_by_text("技术详情", exact=True)
            notes = page.get_by_label("更新说明")
            upload = field("ipa")
            long_text = "\n".join(f"{i}. 优化安装与更新体验，修复已知问题。" for i in range(1, 81))
            for width, height in ((1920, 1080), (430, 932), (320, 640)):
                size(width, height)
                page.evaluate("window.scrollTo(0, 0)")
                expect(bundle).to_be_hidden()
                shot(f"apps-{width}-empty")
                details.press("Enter")
                expect(bundle).to_be_visible()
                details.press("Space")
                expect(bundle).to_be_hidden()
                file_box = upload.bounding_box()
                compact = file_box["height"]
                for value in ("", "测试更新"):
                    notes.fill(value)
                    box = notes.bounding_box()
                    assert box["height"] == compact
                    if width > 1040:
                        assert box["y"] == file_box["y"]
                    else:
                        assert box["y"] > file_box["y"] and box["x"] == file_box["x"]
                notes.press("Enter")
                assert notes.bounding_box()["height"] > compact
                notes.fill(long_text)
                expect(notes).to_have_value(long_text)
                assert notes.evaluate("e => e.scrollHeight > e.clientHeight && e.offsetHeight <= 240")
                size(width, height)
                shot(f"apps-{width}-long")
                notes.fill("")
                assert notes.bounding_box()["height"] == compact
                notes.fill(long_text)
                notes.evaluate("e => e.form.reset()")
                expect(notes).to_have_value("")
                assert notes.bounding_box()["height"] == compact
            # Disabled synthetic sources never contact GitHub.
            page.get_by_text("添加来源", exact=True).click()
            create = page.locator('form[data-form="github"]').filter(has_text="保存来源")
            toggle = create.locator('[name="auto"]')
            expect(toggle).not_to_be_checked()
            toggle.check()
            expect(create.locator('[name="branch"]')).to_be_disabled()
            expect(create.locator('[name="actorID"]')).to_be_visible()
            size(320, 640)
            toggle.uncheck()
            fake = "github_" + "pat_" + "x" * 72
            for name, value in dict(repo="example/mobile", workflow="123", branch="demo", artifact="Example-*", credential=fake).items():
                create.locator(f'[name="{name}"]').fill(value)
            size(320, 640)
            create.locator('[type="submit"]').click()
            expect(page.get_by_text("example/mobile", exact=True)).to_be_visible()
            assert fake not in page.content()
            page.locator('.repo-row [data-menu-toggle]').first.click()
            expect(page.locator('.menu-popover:visible')).to_have_count(1)
            page.locator('.menu-popover:visible [role="menuitem"]', has_text="编辑").click()
            expect(page.locator('[name="credential"]:visible')).to_have_value("")
            act("cancel")
            page.locator('.repo-row [data-menu-toggle]').first.click()
            page.locator('.menu-popover:visible [role="menuitem"]', has_text="删除").click()
            button("确认删除来源").click()
            expect(page.get_by_text("example/mobile", exact=True)).to_have_count(0)
            field("ipa").set_input_files({"name": "demo.ipa", "mimeType": "application/octet-stream", "buffer": (directory / "demo.ipa").read_bytes()})
            notes.fill(long_text)
            button("发布到私有源").click()
            expect(page.locator("#view")).to_contain_text("1.2.3 (7)")
            expect(notes).to_have_value("")
            expect(bundle).to_be_hidden()
            details.click()
            expect(bundle).to_be_visible()
            assert page.locator(".app-notes").text_content().replace("\r\n", "\n") == long_text
            act("app-link")
            expect(page.locator(".app-qr")).to_be_visible()
            expect(page.locator("#once")).to_contain_text("/source.json")
            act("cancel")
        if sub == "device:0":
            expect(page.locator("#view .presence")).to_have_text("在线")
            offline = True
            ctx.set_offline(True)
            expect(page.locator("#view .presence")).to_have_text("状态未知")
            offline = False
            ctx.set_offline(False)
            expect(page.locator("#view .presence")).to_have_text("在线", timeout=16000)
        widths()
        act("back")
        expect(page.locator(".tabbar")).to_be_visible()
    size(1440,980)
    act("ports")
    expect(page.locator("#view")).to_contain_text("尚未验证")
    assert rpc("/api/ports", phone, expected=404)["error"] == "not_found"

    def port_submit(bad=False, forget=False):
        expect(field("password")).to_have_count(0)
        if not forget:
            field("sshPassword").fill("invalid" if bad else info["routerPass"])
        tick = page.locator('dialog input[name="confirmed"]')
        if tick.count():
            tick.check()
        with page.expect_response(lambda r: r.url == url + "/api/ports") as reply:
            page.locator('dialog button[type="submit"]').click()
        if bad:
            assert reply.value.status == 502
            expect(field("sshPassword")).to_have_value("")
            expect(field("password")).to_have_count(0)
        else:
            expect(page.locator("dialog")).not_to_be_visible()
            expect(page.locator("body[aria-busy]")).to_have_count(0)
        return reply.value.status

    act("port-inspect")
    page.keyboard.press("Escape")
    expect(page.locator("dialog")).not_to_be_visible()
    expect(page.locator('[data-do="port-inspect"]:visible').first).to_be_focused()
    page.keyboard.press("Enter")
    field("fingerprint").fill(info["routerPin"])
    port_submit(bad=True)
    expect(page.locator("dialog .error")).to_contain_text("SSH 验证未通过")
    assert port_submit() == 200
    expect(page.locator("#view")).to_contain_text("暂无独立端口规则")
    for name, proto, port_number in [("家庭影音","tcp",20960), ("相册备份","tcp",21910), ("家庭游戏","udp",25025)]:
        act("port-add")
        field("name").fill(name)
        choose("firewall-protocol", proto)
        field("port").fill(str(port_number))
        assert port_submit() == 200
    act("port-close:1")
    assert port_submit() == 200
    expect(page.locator(".port-toggle[aria-checked=true]")).to_have_count(2)
    expect(page.locator(".port-toggle[aria-checked=false]")).to_have_count(1)
    shot("09-ports")
    for width in (320, 375, 430, 768, 1024, 390):
        page.set_viewport_size({"width": width, "height": 844})
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth"), width
    size()
    shot("10-mobile-ports")
    act("port-add")
    field("name").fill("家庭共享")
    field("port").fill("18444")
    page.locator('dialog input[name="confirmed"]').check()
    expect(field("password")).to_have_count(0)
    field("sshPassword").fill(info["routerPass"])
    page.locator('dialog button[type="submit"]').click()
    expect(page.locator("dialog .field-error")).to_contain_text("非保留端口")
    expect(field("sshPassword")).to_have_value("")
    expect(field("password")).to_have_count(0)
    field("port").fill("23001")
    expect(page.locator("dialog .error")).to_be_hidden()
    page.locator('dialog input[name="confirmed"]').check()
    field("port").fill("23000")
    expect(page.locator('dialog input[name="confirmed"]')).not_to_be_checked()
    expect(page.locator("dialog .check")).to_contain_text("TCP 23000")
    assert page.evaluate("document.querySelector('dialog').scrollWidth<=document.querySelector('dialog').clientWidth")
    shot("11-add-port")
    act("cancel")
    act("port-open:1")
    assert port_submit() == 200
    act("port-close:1")
    assert port_submit() == 200
    act("port-forget:1")
    assert port_submit(forget=True) == 200
    expect(page.locator(".port-toggle")).to_have_count(2)
    act("port-add")
    field("name").fill("回执中断")
    field("port").fill("21998")
    assert port_submit() == 502
    expect(page.locator("#view")).to_contain_text("上次变更待核对")
    expect(page.locator(".port-toggle")).to_have_count(0)
    act("port-inspect")
    assert port_submit() == 200
    expect(page.locator(".port-toggle[aria-checked=true]")).to_have_count(3)
    assert page.evaluate("localStorage.length===0 && sessionStorage.length===0")
    assert info["routerPass"] not in page.content()
    page.set_viewport_size({"width": 1440, "height": 980})
    act("services")
    expect(page.locator('[data-nav="webdav"]')).to_have_count(0)
    act("legacy")
    expect(page.locator("#title")).to_have_text("旧入口详情")
    assert rpc("/api/webdav", phone, expected=404)["error"] == "not_found"
    expect(page.locator('#view [data-do="dav-port"]')).to_have_count(0)
    act("dav-inspect")
    expect(page.locator('input[type="password"]')).to_have_count(0)
    button("开始检查").click()
    expect(page.locator("dialog h2")).to_have_text("核对绿联证书")
    assert len(page.locator("dialog code").text_content()) == 64
    assert not page.locator("dialog form").evaluate("f=>f.checkValidity()")
    page.locator('dialog input[name="confirmed"]').check()
    button("确认并启用").click()
    expect(page.locator("#view")).to_contain_text("已启用")
    expect(page.locator("#view")).to_contain_text("sync.example.test:18445")
    act("ports")
    act("port-add")
    field("name").fill("绿联 WebDAV")
    field("port").fill("18445")
    assert port_submit() == 200
    expect(page.locator("#view")).to_contain_text("已放行")
    act("services")
    expect(page.locator("#view")).to_contain_text("旧入口")
    assert rpc("/api/services", phone, expected=404)["error"] == "not_found"
    act("template")
    act("choose:webdav")
    expect(field("subdomain")).to_have_value("webdav")
    expect(field("ip")).to_have_value("192.168.7.21")
    expect(page.locator("#full-url")).to_contain_text("webdav.example.test:18443")
    field("port").fill("18444")
    expect(page.locator("#service-port-error")).to_contain_text("管理端口")
    field("port").fill("80")
    expect(page.locator("#service-port-error")).to_contain_text("WebDAV 仅支持 HTTPS")
    field("port").fill("5006")
    expect(page.locator("#service-port-error")).to_be_hidden()
    shot("14-add-service")
    widths()
    shot("15-mobile-add-service")
    field("name").fill("家庭文件")
    button("检查并预览").click()
    expect(page.locator("#title")).to_have_text("确认转发")
    expect(page.locator("#view")).to_contain_text("新增 CNAME")
    assert not page.locator("#view form").evaluate("f=>f.checkValidity()")
    page.go_back()
    expect(field("name")).to_have_value("家庭文件")
    field("name").fill("绿联 WebDAV")
    button("检查并预览").click()
    expect(page.locator("#title")).to_have_text("确认转发")
    widths()
    shot("16-mobile-check-service")
    page.locator('#view input[name="confirmed"]').check()
    button("确认并启用").click()
    expect(page.locator("#title")).to_have_text("外网访问")
    expect(page.locator('[data-do="route:0"]')).to_contain_text("已启用",timeout=16000)
    dav_navigation(browser, info)
    act("template")
    act("choose:web")
    port = field("port")
    issue = page.locator("#service-port-error")
    scheme = page.get_by_role("combobox", name="内网协议")
    dns = page.get_by_role("combobox", name="解析方式")
    checks = []
    page.on("request", lambda req: checks.append(req.method) if req.url == url + "/api/services" else None)
    field("name").fill("管理端")
    field("subdomain").fill("admin")
    port.fill("18444")
    expect(port).to_have_attribute("aria-invalid", "true")
    expect(port).to_have_attribute("aria-describedby", "service-port-error")
    expect(issue).to_contain_text("18444 是叠应保留的管理端口")
    expect(issue).to_contain_text("可信局域网")
    expect(issue).to_contain_text("管理安全 → 远程管理")
    button("检查并预览").click()
    expect(port).to_be_focused()
    shot("16a-management-port")
    dns.press("Enter")
    dns.press("End")
    dns.press("Enter")
    expect(page.locator("#dns-hint")).to_contain_text("暂勿修改解析记录")
    dns.press("Enter")
    dns.press("Home")
    dns.press("Enter")
    expect(page.locator("#dns-hint")).to_contain_text("确认启用后")
    for value, hint in [("0", "整数"), ("1.5", "整数"), ("1e4", "整数"), ("65536", "整数"),
                        ("1023", "1024 以下"), ("80", "仅支持 HTTP"), ("5006", "仅供 WebDAV"),
                        ("8443", "保留端口"), ("18443", "同步端口")]:
        port.fill(value)
        expect(issue).to_contain_text(hint)
    for value in ("443", "1024", "65535", "8888"):
        port.fill(value)
        expect(issue).to_be_hidden()
        assert port.get_attribute("aria-invalid") is None
    assert not checks
    field("name").fill("家庭相册")
    field("subdomain").fill("photos")
    # The loopback site actually speaks HTTP. HTTPS must fail without a downgrade.
    button("检查并预览").click()
    expect(issue).to_contain_text("明文 HTTP")
    expect(port).to_be_focused()
    assert checks == ["POST"]
    # The same target can go offline before a retry. Do not retain the earlier diagnosis.
    page.route(url + "/api/services", lambda r: r.fulfill(status=502, json={"error": "route_offline"}), times=1)
    button("检查并预览").click()
    expect(page.locator(".submit-row .error")).to_contain_text("未能连接")
    expect(issue).to_be_hidden()
    scheme.press("Enter")
    scheme.press("End")
    expect(scheme).to_have_text("HTTPS")
    scheme.press("Escape")
    expect(scheme).to_be_focused()
    expect(scheme).to_have_attribute("aria-expanded", "false")
    scheme.press("Space")
    scheme.press("ArrowDown")
    scheme.press("Enter")
    expect(scheme).to_have_text("HTTP")
    expect(issue).to_be_hidden()
    expect(page.locator(".submit-row .error")).to_be_hidden()
    port.fill("443")
    expect(issue).to_contain_text("仅支持 HTTPS")
    port.fill("8888")
    dns.press("Enter")
    dns.press("End")
    dns.press("Tab")
    expect(dns).to_have_text("自动添加或沿用 CNAME")
    assert checks == ["POST", "POST"]
    field("websocket").check()
    button("检查并预览").click()
    expect(page.locator("#view")).to_contain_text("内网一段使用 HTTP")
    expect(page.locator(".ds-picker-list")).to_have_count(0)
    page.go_back()
    expect(scheme).to_have_text("HTTP")
    expect(port).to_have_value("8888")
    expect(field("websocket")).to_be_checked()
    button("检查并预览").click()
    expect(page.locator("#view")).to_contain_text("内网一段使用 HTTP")
    field("confirmed").check()
    button("确认并启用").click()
    expect(page.locator('[data-do="route:1"]')).to_contain_text("已启用",timeout=16000)
    size(1440,980)
    shot("12-webdav")
    widths()
    shot("13-mobile-webdav")
    size(375,480)
    page.evaluate("window.scrollTo(0,95)")
    before = page.evaluate("window.scrollY")
    act("route:0")
    expect(page.locator("#view")).to_contain_text("https://webdav.example.test:18443/")
    expect(page.locator(".tabbar")).not_to_be_visible()
    act("back")
    expect(page.locator(".tabbar")).to_be_visible()
    assert abs(page.evaluate("window.scrollY") - before) <= 1
    size()
    act("route:1")
    expect(page.locator("#view")).to_contain_text("WebSocket")
    operations = []
    def service_request(request):
        if request.url.endswith("/api/services") and request.method == "POST":
            operations.append(request.post_data_json["operation"])
    page.on("request", service_request)
    size(1440, 980)
    stop = button("停用此服务")
    stop.press("Enter")
    expect(page.locator("dialog h2")).to_be_focused()
    page.keyboard.press("Escape")
    expect(stop).to_be_focused()
    assert not operations
    act("service-off:1")
    button("确认停用").click()
    expect(page.locator("#view")).to_contain_text("已停用")
    expect(button("更多服务操作")).to_have_count(0)
    act("service-remove:1")
    button("取消").click()
    expect(button("移除服务")).to_be_focused()
    size()
    menu = button("更多服务操作")
    menu.press("ArrowDown")
    expect(page.get_by_role("menu", name="更多服务操作")).to_be_visible()
    item = page.get_by_role("menuitem", name="移除服务")
    expect(item).to_be_focused()
    item.press("Enter")
    button("取消").click()
    expect(menu).to_be_focused()
    assert operations == ["disable"]
    menu.click()
    act("service-remove:1")
    button("确认移除").click()
    expect(page.locator("#title")).to_have_text("外网访问")
    page.remove_listener("request", service_request)
    assert operations == ["disable", "remove"]
    # The server challenges a new sensitive target before its first HEAD.
    # No ticket or acknowledgement is retained in an editable draft.
    act("template")
    act("choose:web")
    field("name").fill("家庭相册")
    field("subdomain").fill("photos")
    field("port").fill("9443")
    expect(page.locator("#service-port-hint")).to_contain_text("敏感端口")
    assert field("port").evaluate("el=>el.validity.valid")
    operations.clear()
    page.on("request", service_request)
    inspect = button("检查并预览")
    for width, height in ((1440, 980), (390, 844), (320, 640), (320, 480)):
        size(width, height)
        inspect.click()
        box = page.get_by_role("dialog", name="核对敏感端口")
        expect(box.locator("h2")).to_be_focused()
        for text in ("https://photos.example.test:18443/", "https://192.168.7.21:9443", "身份验证", "访问控制", "互联网用户"):
            expect(box).to_contain_text(text)
        assert box.evaluate("""el => {
            const r=el.getBoundingClientRect(), b=el.querySelector('.dialog-body')
            return r.left>=0 && r.right<=innerWidth && r.top>=-1 && r.bottom<=innerHeight+1 &&
                b.scrollWidth<=b.clientWidth && b.clientHeight>0
        }"""), width
        expect(field("riskConfirmed")).not_to_be_checked()
        shot(f"16b-port-risk-{width}-{height}")
        button("确认并检查").click()
        expect(field("riskConfirmed")).to_be_focused()
        assert operations[-1] == "inspect"
        with page.expect_response(lambda r: r.url == url + "/api/services" and r.request.post_data_json["operation"] == "cancelRisk") as cancelled:
            if width == 1440:
                page.keyboard.press("Escape")
            else:
                button("取消").click()
        assert cancelled.value.status == 200
        expect(inspect).to_be_focused()
    assert operations == ["inspect", "cancelRisk"] * 4
    operations.clear()
    field("port").fill("8888")
    expect(page.locator("#service-port-hint")).not_to_contain_text("敏感端口")
    field("port").fill("9443")
    size(390, 844)
    inspect.click()
    expect(field("riskConfirmed")).not_to_be_checked()
    field("riskConfirmed").check()
    button("确认并检查").click()
    expect(page.locator("#view")).to_contain_text("敏感端口 · 9443")
    expect(page.locator("#view")).to_contain_text("HTTP 401")
    expect(field("confirmed")).not_to_be_checked()
    shot("16c-port-risk-preview")
    field("confirmed").check()
    button("确认并启用").click()
    expect(page.locator('[data-do="route:1"]')).to_contain_text("已启用", timeout=16000)
    assert operations == ["inspect", "inspect", "apply"]
    act("route:1")
    act("service-off:1")
    button("确认停用").click()
    expect(page.locator("#view")).to_contain_text("已停用")
    act("service-on:1")
    expect(field("port")).to_have_value("9443")
    inspect.click()
    expect(field("riskConfirmed")).not_to_be_checked()
    with page.expect_response(lambda r: r.url == url + "/api/services" and r.request.post_data_json["operation"] == "cancelRisk"):
        button("取消").click()
    act("back")
    expect(page.locator("#view")).to_contain_text("已停用")
    assert operations[3:] == ["disable", "inspect", "cancelRisk"]
    page.remove_listener("request", service_request)
    print("PASS sensitive HTTPS 9443: unchecked warning, focus, cancellation, one approval and apply, disabled recheck at desktop, 390 and 320")
    size(1440, 980)
    act("cert")
    expect(page.locator("#view")).to_contain_text("webdav.example.test")
    act("service-cert:0")
    act("filter-cert")
    expect(page.locator("#log-filter")).to_have_value("cert")
    expect(page.locator("#domain-filter")).to_have_value("webdav.example.test")
    size(1440,980)
    act("services")
    act("legacy")
    act("dav-disable")
    expect(page.locator('input[type="password"]')).to_have_count(0)
    page.locator('dialog input[name="confirmed"]').check()
    button("确认停用").click()
    expect(page.locator("#view")).to_contain_text("未启用")
    act("ports")
    act("port-close:0")
    assert port_submit() == 200
    expect(page.locator("#view")).to_contain_text("已关闭")
    assert page.evaluate("localStorage.length===0 && sessionStorage.length===0")
    rpc("/v1/init", phone)
    act("devices")
    act("refresh")
    expect(page.locator('.paired [data-do="device:2"] .presence')).to_have_text("在线")
    shot("07-devices")
    act("device:2")
    act("revoke:2")
    expect(field("password")).to_have_count(0)
    button("确认撤销").click()
    expect(page.get_by_text("已撤销", exact=True)).to_be_visible()
    rpc("/v1/init", phone, expected=401)
    act("backup")
    expect(page.locator(".schedule-card")).to_contain_text("未挂载")
    expect(page.locator(".mount-snippet")).to_contain_text("./backups:/backups")
    widths()
    shot("17-mobile-mount")
    folder = directory / "backups"
    folder.mkdir(mode=0o700)
    act("refresh")
    expect(page.locator(".schedule-card")).to_contain_text("未启用")
    act("schedule")
    expect(field("at")).to_have_value("03:00")
    expect(field("keep")).to_have_value("14")
    widths()
    shot("18-mobile-setup")
    field("keep").fill("2")
    field("pass").fill(passphrase)
    field("repeat").fill(passphrase)
    act("refresh")
    assert field("pass").evaluate("el=>el.value.length>0")
    # A rejected probe must be visible inline, without exposing native errors.
    page.route("**/api/schedule", lambda r: r.fulfill(status=422, json={
        "error": "schedule_write", "failure": {"step": "probe_remove", "reason": "denied"}}), times=1)
    button("启用并立即备份").click()
    expect(page.locator('form[data-form="schedule"] .error')).to_contain_text("删除检查文件失败。访问被拒绝")
    expect(field("pass")).to_have_value("")
    widths()
    field("pass").fill(passphrase)
    field("repeat").fill(passphrase)
    button("启用并立即备份").click()
    expect(page.locator(".schedule-card")).to_contain_text("已启用",timeout=45000)
    expect(page.locator(".schedule-card")).to_contain_text("2 份")
    first = page.locator(".backup-file code").inner_text()
    assert [p.name for p in folder.iterdir()] == [first]
    assert (folder / first).read_bytes().startswith(b"age-encryption.org/v1")
    assert page.evaluate("localStorage.length===0 && sessionStorage.length===0 && !document.querySelector('input[type=password]')")
    widths()
    shot("19-mobile-scheduled")
    for reason, hint in [("readonly", "文件系统只读"), ("space", "存储空间或可用文件数不足"),
                         ("quota", "已超出配额"), ("unsupported", "文件系统不支持"), ("unknown", "未能确定具体原因")]:
        card = page.evaluate("""reason => {
            const saved = state.schedule
            try {
                state.schedule = {...saved, issue:'schedule_write', failure:{step:'rename', reason}}
                return scheduleCard()
            } finally { state.schedule = saved }
        }""", reason)
        assert "重命名备份文件失败。" + hint in card
    act("schedule")
    expect(field("pass")).to_have_count(0)
    field("keep").fill("3")
    button("保存计划").click()
    expect(page.locator(".schedule-card")).to_contain_text("3 份")
    act("backup-run")
    expect(page.locator(".backup-file code")).not_to_have_text(first,timeout=45000)
    expect(page.locator(".schedule-card")).to_contain_text("已启用")
    assert len(list(folder.glob("*.db.age"))) == 2
    size(1440,980)
    shot("08-backup")
    page.locator('.schedule-card [data-menu-toggle="backup-schedule"]').click()
    page.locator('.menu-popover:visible [role="menuitem"]', has_text="停用定时备份").click()
    button("确认停用").click()
    expect(page.locator(".schedule-card")).to_contain_text("未启用")
    assert len(list(folder.glob("*.db.age"))) == 2
    act("backup-download")
    form = page.locator('form[data-form="backup"]')
    form.locator('[name="pass"]').fill(passphrase)
    form.locator('[name="repeat"]').fill(passphrase)
    expect(form.locator('[name="password"]')).to_have_count(0)
    with page.expect_download() as dl:
        form.locator('[type="submit"]').click()
    dest = directory / "snapshot.db.age"
    dl.value.save_as(dest)
    assert dest.read_bytes().startswith(b"age-encryption.org/v1")
    # Exercise the existing recovery form with actual scheduled ciphertext.
    dest = folder / first
    act("restore")
    restore_file = page.locator('form[data-form="restore"] [name="file"]').element_handle()
    form = page.locator('form[data-form="restore"]')
    form.locator('[name="file"]').set_input_files({"name": dest.name, "mimeType": "application/octet-stream", "buffer": dest.read_bytes()})
    form.locator('[name="pass"]').fill(passphrase)
    expect(form.locator('[name="password"]')).to_have_count(0)
    form.locator('[name="confirm"]').check()
    act("refresh")
    assert restore_file.evaluate("e=>e.isConnected && e.files.length===1")
    assert form.evaluate("f=>f.checkValidity() && f.elements.file.files.length===1"), "restore input lost"
    assert page.evaluate("""async () => {
        const req={operation:'inspect',revision:state.services.revision,kind:'web',scheme:'https',ip:state.services.nas,
            port:9443,subdomain:'photos',name:'家庭相册',editing:'photos.example.test'}
        const {risk}=await api('services',req)
        window.retryAfterRestore=()=>api('services',{...req,riskConfirmed:true,riskTicket:risk.ticket})
            .then(()=>false,err=>err.code==='route_stale')
        return !!risk.ticket
    }""")
    with page.expect_response(lambda r: r.url == url + "/api/restore", timeout=45000) as restored:
        form.locator('[type="submit"]').click()
    if restored.value.status != 200:
        print("restore HTTP status", restored.value.status)
        raise AssertionError("restore failed")
    expect(page.get_by_text("下载恢复前的副本", exact=True)).to_be_visible(timeout=15000)
    assert page.evaluate("""async () => {
        const stale=await window.retryAfterRestore()
        delete window.retryAfterRestore
        const {services}=await api('status')
        return stale && !services.broken && services.rules.length===2 &&
            services.rules[0].spec.enabled && !services.rules[1].spec.enabled && services.rules[1].spec.port===9443
    }""")
    print("PASS database restore keeps WebDAV active, sensitive route disabled and pre-restore risk ticket invalid")
    rpc("/v1/init", writer, expected=401)
    act("devices")
    expect(page.locator('[data-presence="revoked"]')).to_have_count(3)
    expect(page.locator('.paired .presence')).to_have_count(0)
    act("logout")
    expect(page.get_by_text("欢迎回来", exact=True)).to_be_visible()
    field("password").fill(password)
    button("登录").click()
    expect(page.locator("#title")).to_have_text("概览")
    act("logout")
    act("reset")
    second_password = secrets.token_urlsafe(22)
    field("code").fill(recovery)
    field("password").fill(second_password)
    field("repeat").fill(second_password)
    button("重置并登录").click()
    expect(page.locator("#once")).to_be_visible()
    assert page.locator("#once").text_content() != recovery
    button("已保存").click()
    assert not errors, errors
    ctx.close()
    print("PASS browser: IPA upload, private source QR, session reuse, certificate, three devices, task + journal, reservation, revoke, scheduled and manual backup, restore, login, recovery, mobile, NAS port confirmation, shared TLS, DNS preview, WebDAV pin, IPv4 Web, independent firewall and history")


def run(exercise=exercise):
    target = os.getenv("SCREENSHOTS")
    shots = Path(target).resolve() if target else None
    if shots:
        shots.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        fixture = ([os.environ["GO_SERVER"], "-test.run=^TestBrowserHost$", "-test.timeout=6m"]
                   if os.getenv("GO_SERVER") else ["go", "test", "-count=1", "-timeout", "6m", "-run", "^TestBrowserHost$", "."])
        proc = subprocess.Popen(fixture,
                                env=dict(os.environ, LAYOLINK_BROWSER_TEST=str(path)))
        try:
            for _ in range(1800):
                if (path / "fixture.json").exists():
                    break
                if proc.poll() is not None:
                    raise RuntimeError("fixture failed to start")
                time.sleep(.1)
            info = json.loads((path / "fixture.json").read_text())
            with sync_playwright() as p:
                exe = os.getenv("CHROME_BIN") or shutil.which("google-chrome") or shutil.which("chromium")
                options = chromium_options(path, "webdav.example.test", "127.0.0.1:" + str(info["port"]), info["ca"])
                with p.chromium.launch(executable_path=exe, **options) as browser:
                    exercise(browser, info, path, shots)
        finally:
            (path / "stop").touch()
            assert proc.wait(timeout=30) == 0


if __name__ == "__main__":
    try:
        run()
    except Exception as exc:
        # Playwright assertion messages may serialize every field on a page.
        # Keep even short-lived synthetic credentials out of CI failure logs.
        frames = [frame for frame in traceback.extract_tb(exc.__traceback__) if frame.filename == __file__]
        print("Browser acceptance failed:", type(exc).__name__, [(f.name, f.lineno) for f in frames])
        sys.exit(1)
