"""Build a throwaway simulation of namespace transport, never part of the candidate.
Only xattr name constants change. The same Go parser, rejection policy, credential
drop and service code run on Linux. These synthetic bytes do NOT emulate UGOS.
"""
from pathlib import Path
import sys

src = Path(sys.argv[1]).resolve()
assert src != Path(__file__).resolve().parent.parent
path = src / "managed_policy.go"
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
