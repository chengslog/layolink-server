"""Build matching server and directory initializer manifests."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
from version import VERSION_PATTERN

IMAGE = "ghcr.io/chengslog/layolink-server"
SOURCE = Path(__file__).resolve().parent.parent


def render(image, migration=False, *, include_tls=True):
    assert re.fullmatch(re.escape(IMAGE) + r"(@sha256:[0-9a-f]{64}|:go-sha-[0-9a-f]{40}|:go|:latest|:" + VERSION_PATTERN + ")", image)
    text = (SOURCE / "compose.yaml").read_text(encoding="utf-8").rstrip() + "\n"
    source = re.findall(r"^    image: (\S+)$", text, re.M)
    assert len(source) == 2 and source[0] == source[1] and "pull_policy" not in text
    assert re.fullmatch(re.escape(IMAGE) + ":" + VERSION_PATTERN, source[0])
    text = text.replace(source[0], image + ("\n    pull_policy: always" if image == IMAGE + ":latest" else ""))
    if migration:
        text = "# 先停旧项目，使用全新项目名。核对文末原卷名称，保持只读。\n" + text
        text = text.replace("    environment:\n", '    environment:\n      IMPORT_LEGACY: "yes"\n')
        mounts = "      - legacy_data:/legacy:ro\n"
        if include_tls:
            mounts += "      - legacy_tls:/legacy-tls:ro\n"
        text = text.replace("    logging:\n", mounts + "    logging:\n")
        text += """  legacy_data:
    external: true
    name: layolink_sync_data
"""
        if include_tls:
            text += """  legacy_tls:
    external: true
    name: layolink_tls_bundle
"""
    return text


def package(path, image, revision, release):
    assert re.fullmatch(re.escape(IMAGE) + r"@sha256:[0-9a-f]{64}", image)
    assert re.fullmatch("[a-f0-9]{40}", revision)
    assert re.fullmatch(VERSION_PATTERN, release)
    path.mkdir(exist_ok=False, parents=True)
    templates = [[render(ref), render(ref, True), render(ref, True, include_tls=False)]
                 for ref in (IMAGE + ":" + release, IMAGE + ":latest", image)]
    logo = base64.b64encode((SOURCE / "web/logo-horizontal.svg").read_bytes()).decode()
    html = (SOURCE / "ci/installer.html").read_text(encoding="utf-8")
    html = html.replace("@@LOGO@@", logo).replace("@@VERSION@@", release).replace("@@TEMPLATES@@", json.dumps(templates, ensure_ascii=False))
    for name, data in {"compose.yaml": templates[0][0], "compose.migrate.yaml": templates[0][1],
                       "compose.migrate-data.yaml": templates[0][2], "compose.pinned.yaml": templates[2][0],
                       "compose.latest.yaml": templates[1][0], "VERSION": release + "\n",
                       "install.html": html, "REVISION": revision + "\n", "IMAGE": image + "\n"}.items():
        (path / name).write_bytes(data.encode())
    for name in ["INSTALL.md", "BRAND.md", "LICENSE", "NOTICE.md"]:
        shutil.copyfile(SOURCE / name, path / name)
    shots = os.environ.get("SCREENSHOTS")
    if shots:
        output = path / "screenshots"
        output.mkdir()
        for name in ["01-claim", "02-setup", "03-certificate", "04-pending", "05-overview", "06-mobile", "07-devices", "08-backup",
                     "09-ports", "10-mobile-ports", "11-add-port", "12-webdav", "13-mobile-webdav",
                     "14-add-service", "15-mobile-add-service", "16-mobile-check-service",
                     "17-mobile-mount", "18-mobile-setup", "19-mobile-scheduled"]:
            shutil.copyfile(Path(shots) / f"{name}.png", output / f"{name}.png")
    checks = ""
    for file in sorted(p for p in path.rglob("*") if p.is_file()):
        checks += hashlib.sha256(file.read_bytes()).hexdigest() + "  " + file.relative_to(path).as_posix() + "\n"
    (path / "SHA256SUMS").write_bytes(checks.encode())


if __name__ == "__main__":
    package(Path(sys.argv[1]), os.environ["LAYOLINK_IMAGE"], os.environ["GITHUB_SHA"], os.environ["RELEASE_VERSION"])
