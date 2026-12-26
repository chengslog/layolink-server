"""Build a throwaway simulation of namespace transport, never part of the candidate.
The test namespace and a tiny scripted read seam allow deterministic role splits
and pauses. Parser, startup, credential drop and service logic are unchanged.
None of these synthetic bytes emulate a vendor kernel.
"""
from pathlib import Path
import sys

src = Path(sys.argv[1]).resolve()
assert src != Path(__file__).resolve().parent.parent
path = src / "managed_policy.go"
if not path.exists():
    path = src / "managed_linux.go"
text = path.read_text()
for key, alias in {
    "ug.archive_bit": "bit",
    "ug.archive_version": "ver",
    "ug.create_time": "time",
    "system.ugacl_self": "self",
    "system.ugacl_inherit": "merged",
    "system.ugacl_pseudo_inherit_only": "pseudo",
}.items():
    assert text.count('"' + key + '"') == 1
    text = text.replace('"' + key + '"', '"user.lab.' + alias + '"')
path.write_text(text)
# Replaced only in throwaway git-archive copies. The real binary never sees
# any of the synthetic aliases, barriers or provider outcomes.
transport = src / "managed_linux.go"
text = transport.read_text()
needle = "return unix.Fgetxattr(fd, key, buf)"
assert text.count(needle)==1
transport.write_text(text.replace(needle, "return phaseFixtureRead(fd, key, buf)"))
adapter = Path(__file__).with_name("phase_transport.go.in")
(src/"phase_fixture_linux.go").write_bytes(adapter.read_bytes())
