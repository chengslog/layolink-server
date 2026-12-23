"""One deterministic, non-reusable semantic tag per first-parent main revision."""
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parent.parent
VERSION_FILE = "VERSION_BASE"
BASE = (ROOT / VERSION_FILE).read_text(encoding="ascii").strip()
VERSION_PATTERN = r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"


def bump(base, distance):
    match = re.fullmatch(VERSION_PATTERN, base)
    if not match or distance < 0:
        raise ValueError("invalid version base or distance")
    major, minor, patch = match.groups()
    return f"v{major}.{minor}.{int(patch) + distance}"


def version():
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()

    if git("rev-parse", "--is-shallow-repository") != "false":
        raise ValueError("versioning requires complete main history")
    anchor = git("log", "-1", "--first-parent", "--format=%H", "--", VERSION_FILE)
    if not re.fullmatch("[0-9a-f]{40}", anchor):
        raise ValueError("missing version base")
    return bump(BASE, int(git("rev-list", "--first-parent", "--count", anchor + "..HEAD")))


if __name__ == "__main__":
    print(version())
