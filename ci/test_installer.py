"""Exercise the offline GUI and validate its exact clipboard YAML without a daemon."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from playwright.sync_api import sync_playwright
from package import IMAGE, package
from version import bump


def validate(page, directory, image, mode, dav=None, backups=False):
    body = page.locator("#yaml").input_value()
    assert image in body and ":go" not in body and not page.locator("#copy").is_disabled()
    assert page.locator("#ref").text_content() == image
    page.locator("#copy").click()
    page.wait_for_function("window.copied===document.querySelector('#yaml').value")
    file = directory / "generated.yaml"
    file.write_bytes(body.encode("utf8"))
    command = [os.environ["COMPOSE_BIN"]] if os.getenv("COMPOSE_BIN") else ["docker", "compose"]
    model = json.loads(subprocess.check_output(command + ["-p", "ll-check", "-f", str(file), "config", "--format", "json"]))
    assert set(model["services"]) == {"layolink", "directory-init"}
    app = model["services"]["layolink"]
    init = model["services"]["directory-init"]
    assert app["depends_on"]["directory-init"]["condition"] == "service_completed_successfully"
    assert init["image"] == image and init["user"] == "0:0" and init["network_mode"] == "none"
    assert init["read_only"] and init["restart"] == "no" and init["healthcheck"]["disable"]
    assert init["command"] == ["init-directories", "Apps"] + (["backups"] if backups else [])
    assert set(init["cap_add"]) == {"CHOWN", "SETUID", "SETGID"} and not app.get("cap_add")
    for service in [app, init]:
        assert service["cap_drop"] == ["ALL"] and not service.get("privileged")
        assert service["security_opt"] == ["no-new-privileges:true"]
        assert (service.get("pull_policy") == "always") == image.endswith(":latest")
    assert app["image"] == image and app["platform"] == "linux/amd64"
    assert (app.get("pull_policy") == "always") == image.endswith(":latest")
    assert not app.get("build") and not app.get("secrets")
    assert app["user"] == "1000:1000" and app["read_only"]
    assert app["environment"]["ADMIN_IP"] == "10.23.4.57" and app["environment"]["HTTPS_PORT"] == "20443"
    bindings = {("10.23.4.57", "18444", 18444), ("::", "20443", 8443)}
    if dav:
        public, local = dav
        bindings.add(("::", public, 8445))
        assert app["environment"]["WEBDAV_PORT"] == public
        assert app["environment"]["WEBDAV_NAS_PORT"] == local
    else:
        assert "WEBDAV_PORT" not in app["environment"]
    assert {(p["host_ip"], str(p["published"]), p["target"]) for p in app["ports"]} == bindings
    writable = {v["target"]: v for v in app["volumes"] if not v.get("read_only")}
    assert writable["/apps"]["type"] == "bind"
    assert Path(writable["/apps"]["source"]).resolve() == (directory / "Apps").resolve()
    assert body.count("      - ./Apps:/apps\n") == 2
    assert {v["target"]: v for v in init["volumes"]} == {k: v for k, v in writable.items() if k in ("/apps", "/backups")}
    assert set(writable) - {"/apps"} == ({"/private", "/data", "/backups"} if backups else {"/private", "/data"})
    for target, name in [("/private", "go_private"), ("/data", "go_data")]:
        assert writable[target]["type"] == "volume" and writable[target]["source"] == name
    if backups:
        assert writable["/backups"]["type"] == "bind"
        assert Path(writable["/backups"]["source"]).resolve() == (directory / "backups").resolve()
        assert body.count("      - ./backups:/backups\n") == 2
        assert page.locator("#backup-help").is_visible()
    else:
        assert not page.locator("#backup-help").is_visible()
    if mode:
        assert app["environment"]["IMPORT_LEGACY"] == "yes"
        mounts = {"/legacy", "/legacy-tls"} if mode == 1 else {"/legacy"}
        assert {v["target"] for v in app["volumes"] if v.get("read_only")} == mounts
        names = {"test18443_sync_data", "001"} if mode == 1 else {"test18443_sync_data"}
        assert {v["name"] for v in model["volumes"].values() if v.get("external")} == names
    else:
        assert len(app["volumes"]) == 3 + int(backups) and "IMPORT_LEGACY" not in app["environment"]


def run():
    with tempfile.TemporaryDirectory() as tmp, sync_playwright() as p:
        folder = Path(tmp) / "installer"
        image = IMAGE + "@sha256:18443" + "e" * 59
        release = bump("v1.0.9", 3)
        assert release == "v1.0.12"
        package(folder, image, "1" * 40, release)
        assert (folder / "VERSION").read_text().strip() == release
        assert IMAGE + ":" + release in (folder / "compose.yaml").read_text()
        exe = os.getenv("CHROME_BIN") or shutil.which("google-chrome") or shutil.which("chromium")
        with p.chromium.launch(executable_path=exe, args=["--disable-background-networking"]) as browser:
            page = browser.new_page(viewport={"width": 1440, "height": 960})
            page.set_default_timeout(5000)
            page.context.set_offline(True)
            page.add_init_script("Object.defineProperty(navigator,'clipboard',{value:{writeText:async s=>{window.copied=s}}})")
            page.goto((folder / "install.html").as_uri())
            assert page.locator("#channel").input_value()=="0"
            assert page.locator("img").evaluate("el=>el.naturalWidth===1502")
            assert page.locator("#copy").is_disabled()
            for address in ("1.1.1.1", "::", "localhost", "10.256.3.4", "127.0.0.1", "192.168.1.2#"):
                page.locator("#ip").fill(address)
                assert not page.locator("#yaml").input_value()
            page.locator("#ip").fill("10.23.4.57")
            for port in ("443", "18444", "65536"):
                page.locator("#port").fill(port)
                assert page.locator("#copy").is_disabled()
            page.locator("#port").fill("20443")
            validate(page, folder, IMAGE + ":" + release, 0)
            page.locator("#dav").check()
            validate(page, folder, IMAGE + ":" + release, 0, ("18445", "5006"))
            for bad in ("18444", "5006", "20443", "8445", "443", "65536", "9443"):
                page.locator("#dav-public").fill(bad)
                assert page.locator("#copy").is_disabled()
            page.locator("#dav-public").fill("21445")
            page.locator("#dav-local").fill("5005")
            assert page.locator("#copy").is_disabled()
            page.locator("#dav-local").fill("6006")
            page.locator("#dav").uncheck()
            page.locator("#mode").select_option("1")
            for bad in ("", "abc:def", "abc#def", "../../data", "layolink_tls_bundle"):
                page.locator("#db").fill(bad)
                assert page.locator("#copy").is_disabled()
            page.locator("#db").fill("test18443_sync_data")
            page.locator("#tls").fill("001")
            for channel, ref in [("0", IMAGE + ":" + release), ("1", IMAGE + ":latest"), ("2", image)]:
                page.locator("#channel").select_option(channel)
                for mode in (1,2,0):
                    page.locator("#mode").select_option(str(mode))
                    assert page.locator("#tls-field").is_visible() == (mode == 1)
                    validate(page, folder, ref, mode)
                    page.locator("#dav").check()
                    validate(page, folder, ref, mode, ("21445", "6006"))
                    page.locator("#backups").check()
                    validate(page, folder, ref, mode, ("21445", "6006"), backups=True)
                    page.locator("#dav").uncheck()
                    validate(page, folder, ref, mode, backups=True)
                    page.locator("#backups").uncheck()
            page.locator("#backups").check()
            page.locator("#dav").check()
            page.set_viewport_size({"width": 390, "height": 844})
            assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
            print("PASS offline installer: 9 image and migration modes x WebDAV on/off x backups on/off, original named volumes preserved")


if __name__ == "__main__":
    run()
