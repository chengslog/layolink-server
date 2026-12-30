"""Loopback console with fabricated catalog/Actions responses. No GitHub traffic."""
import json
import secrets
from playwright.sync_api import expect
from browser import run
from fixture_tls import lan_origin


def exercise(browser, info, directory, shots):
    ctx = browser.new_context(locale="zh-CN", timezone_id="Asia/Shanghai",
                              viewport={"width": 1366, "height": 920}, service_workers="block")
    page = ctx.new_page()
    page.set_default_timeout(6000)
    errors, requests = [], []
    page.on("pageerror", lambda error: errors.append(type(error).__name__))
    a = dict(issue="", packageReady=True, feeds=dict(sources=[]), versions=[])
    url = info["url"]
    lan = lan_origin(info)

    def respond(route):
        if not route.request.url.startswith(url + "/"):
            route.abort()
        elif route.request.url == url + "/api/status":
            response = lan.request(route.request)
            assert response["status"] == 200
            data = json.loads(response["body"])
            data["apps"] = a
            data["certificate"].update(ready=True, domain="demo.test", serving="demo.test")
            route.fulfill(json=data)
        elif route.request.url == url + "/api/github":
            body = route.request.post_data_json
            requests.append(body["operation"])
            assert body["operation"] == "check"
            a["feeds"]["sources"][0]["Checking"] = True
            route.fulfill(json={"ok": True})
        else:
            lan.serve(route)

    page.route("**/*", respond)
    page.goto(url)
    password = secrets.token_urlsafe(22)
    for name, value in dict(code=info["code"], password=password, repeat=password).items():
        page.locator(f'input[name="{name}"]').fill(value)
    page.get_by_role("button", name="认领并登录").click()
    page.get_by_role("button", name="已保存").click()
    page.locator('aside [data-do="apps"]').click()
    expect(page.locator("#title")).to_have_text("应用管理")
    page.wait_for_timeout(300)

    def refresh():
        page.evaluate("refresh(false,true)")

    def shot(name, width=1366, height=920):
        page.set_viewport_size(dict(width=width, height=height))
        page.evaluate("window.scrollTo(0,0)")
        page.wait_for_timeout(120)
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth"), name
        if shots:
            page.screenshot(path=shots / (name + ".png"))

    def version(n, source="", run=0):
        return dict(version="1.2."+str(n-40), buildVersion=str(n),
                    origin=(source+" · #"+str(run)+" · "+"a"*40 if source else ""),
                    date=f"2026-12-2{n-40}T03:18:00Z", size=9860000, sha256="0"*64)

    def feed(id_, repo, auto):
        return dict(ID=id_, Repo=repo, Auto=auto, Enabled=True, Candidate={}, Workflow="123",
                    Branch="demo", Artifact="Demo", RepoID="22", ActorID="55",
                    Checked="2026-12-27T06:10:00Z", Result="未发现新的获准发布构建")

    expect(page.locator(".ios-release")).to_contain_text("尚未发布")
    shot("empty", 390, 844)
    public = feed("p", "example/layolink-ios-public", True)
    private = feed("s", "example/layolink-ios", False)
    a["feeds"]["sources"] = [public, private]
    a["versions"] = [version(45, public["Repo"], 115), version(44), version(43, private["Repo"], 112)]
    public.update(Result="已自动发布 1.2.5 (45)", Latest=dict(Run="115", Stage="processed", Version="1.2.5", Build="45"))
    private.update(Candidate=dict(Key="demo", Run="116", Name="LayoLink-1.2.6-46-unsigned", SHA="b"*40,
                                  Digest="sha256:"+"c"*64), Result="等待管理员确认此构建")
    refresh()
    rows = page.locator(".repo-row")
    expect(rows).to_have_count(2)
    expect(rows.last).to_contain_text("1.2.3 (43)")
    expect(rows.last).to_contain_text("待批准")
    expect(rows.first).to_contain_text("1.2.5 (45)")
    expect(page.locator(".ios-release")).to_contain_text(public["Repo"])
    shot("desktop")
    shot("mobile", 390, 920)
    shot("narrow", 320, 900)
    page.locator('[data-menu-toggle="feed-p"]').click()
    expect(page.locator('#menu-feed-p')).to_be_visible()
    page.locator('#menu-feed-p [data-do="feed-edit:p"]').click()
    expect(page.locator('dialog [name="auto"]')).to_be_checked()
    expect(page.locator('dialog [name="credential"]')).to_have_value("")
    shot("edit", 390, 844)
    page.locator("dialog [data-do=cancel]").click()
    page.mouse.move(0, 0)
    for w in (360, 375, 430, 720, 760, 761, 900, 901, 1024, 1280, 1920):
        page.set_viewport_size({"width": w, "height": 850})
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth"), w

    page.locator('[data-do="feed-approve:s"]').click()
    expect(page.locator("dialog")).to_contain_text("运行 #116")
    page.locator("dialog [data-do=cancel]").click()
    page.locator('input[name="ipa"]').set_input_files(directory / "demo.ipa")
    page.locator('textarea[name="notes"]').fill("未保存的草稿")
    page.evaluate("""() => {
      const button=document.querySelector('[data-do="feed-check:p"]')
      button.click()
      button.click()
    }""")
    expect(rows.first.locator('[data-do="feed-check:p"]')).to_be_disabled()
    assert requests == ["check"]
    page.locator('[data-menu-toggle="feed-s"]').click()
    page.locator('#menu-feed-s [data-do="feed-edit:s"]').click()
    field = page.locator('dialog input[name="repo"]')
    field.fill("example/edited")
    public.update(Checking=False, Result="未发现新的获准发布构建",
                  Latest=dict(Run="117", Stage="unsigned", Version="1.2.7", Build="47"))
    expect(rows.first).to_contain_text("未获授权", timeout=11000)
    expect(field).to_have_value("example/edited")
    expect(page.locator("textarea")).to_have_value("未保存的草稿")
    assert page.locator('input[name="ipa"]').evaluate("e=>e.files.length") == 1
    page.locator("dialog [data-do=cancel]").click()
    page.locator('[data-menu-toggle="feed-s"]').click()
    page.locator('#menu-feed-s [data-do="feed-delete:s"]').click()
    expect(page.locator("dialog")).to_contain_text(private["Repo"])
    page.locator("dialog [data-do=cancel]").click()
    assert requests == ["check"]
    a["versions"].insert(0, version(46))
    refresh()
    expect(page.locator(".ios-release")).to_contain_text("手动上传或原发布接口")
    expect(page.locator(".ios-release")).to_contain_text("1.2.6")
    expect(rows.first).to_contain_text("1.2.5 (45)")
    page.mouse.move(0, 0)
    shot("manual", 1280, 900)
    private.update(Result="同一构建号内容不同，已暂停此版本，请核查后使用新构建号", Candidate={})
    public.update(Result="令牌失效、无读取权限或请求已限流", Latest={})
    refresh()
    expect(rows.first).to_contain_text("检查异常")
    expect(rows.last).to_contain_text("冲突暂停")
    shot("errors", 390, 1000)
    public.update(Repo="example/"+"long"*24, Result="检查失败 "+("x"*240))
    a["packageReady"] = False
    refresh()
    expect(page.locator(".ios-release")).to_contain_text("安装包不可用")
    expect(page.locator("[data-do=app-link]")).to_have_count(0)
    shot("long", 320, 1080)
    public.update(Repo="example/fresh", Enabled=False, Result="", Checked="", Latest={})
    private.update(Candidate=dict(Run="118", Key="other", Name="LayoLink-unsigned"),
                   Result="等待管理员确认此构建")
    refresh()
    expect(rows.first).to_contain_text("未检查")
    expect(rows.first).to_contain_text("停用")
    expect(rows.first.locator('[data-do="feed-check:p"]')).to_have_count(0)
    expect(rows.last).to_contain_text("运行 #118")
    assert "1.2.6" not in rows.last.inner_text()
    assert "1.2.6" not in rows.first.inner_text()
    assert not errors, errors
    print("PASS dashboard: dual sources, approval, per-repo releases, historical upload, empty, unavailable, denial, conflict, long text, refresh with draft/file, single check, delete cancellation")
    ctx.close()


if __name__ == "__main__":
    run(exercise)
