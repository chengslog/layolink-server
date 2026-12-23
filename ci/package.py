"""Build a credential-free, offline, digest-pinned GUI installation bundle."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys

IMAGE = "ghcr.io/chengslog/layolink-server"
SOURCE = Path(__file__).resolve().parent.parent


def render(image, migration=False):
    assert re.fullmatch(re.escape(IMAGE) + r"(@sha256:[0-9a-f]{64}|:go-sha-[0-9a-f]{40}|:go)", image)
    text = (SOURCE / "compose.yaml").read_text(encoding="utf-8").rstrip() + "\n"
    assert text.count(IMAGE + ":go") == 1
    text = text.replace(IMAGE + ":go", image)
    if migration:
        text = "# 旧项目请先停止。核对文末原数据卷、证书卷名称，保持只读。\n" + text
        text = text.replace("    environment:\n", '    environment:\n      IMPORT_LEGACY: "yes"\n')
        text = text.replace("    logging:\n", """      - legacy_data:/legacy:ro
      - legacy_tls:/legacy-tls:ro
    logging:
""")
        text += """  legacy_data:
    external: true
    name: layolink_sync_data
  legacy_tls:
    external: true
    name: layolink_tls_bundle
"""
    return text


def package(path, image, revision):
    assert re.fullmatch(IMAGE + r"@sha256:[0-9a-f]{64}", image)
    assert re.fullmatch("[a-f0-9]{40}", revision)
    path.mkdir(exist_ok=False, parents=True)
    fresh = render(image)
    migration = render(image, True)
    logo = base64.b64encode((SOURCE / "web/logo-horizontal.svg").read_bytes()).decode()
    html = (SOURCE / "ci/installer.html").read_text(encoding="utf-8")
    html = html.replace("@@LOGO@@", logo).replace("@@TEMPLATES@@", json.dumps([fresh, migration], ensure_ascii=False))
    for name, data in {"compose.yaml": fresh, "compose.migrate.yaml": migration,
                       "install.html": html, "REVISION": revision + "\n", "IMAGE": image + "\n"}.items():
        (path / name).write_bytes(data.encode())
    for name in ["INSTALL.md", "BRAND.md"]:
        shutil.copyfile(SOURCE / name, path / name)
    shots = os.environ.get("SCREENSHOTS")
    if shots:
        output = path / "screenshots"
        output.mkdir()
        for name in ["01-claim", "02-setup", "03-certificate", "04-pending", "05-overview", "06-mobile", "07-devices", "08-backup"]:
            shutil.copyfile(Path(shots) / f"{name}.png", output / f"{name}.png")
    checks = ""
    for file in sorted(p for p in path.rglob("*") if p.is_file()):
        checks += hashlib.sha256(file.read_bytes()).hexdigest() + "  " + file.relative_to(path).as_posix() + "\n"
    (path / "SHA256SUMS").write_bytes(checks.encode())


if __name__ == "__main__":
    package(Path(sys.argv[1]), os.environ["LAYOLINK_IMAGE"], os.environ["GITHUB_SHA"])
