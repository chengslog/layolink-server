"""Build a throwaway simulation of namespace transport, never part of the candidate.
The test namespace and a tiny scripted read seam allow deterministic role splits
and pauses. Parser, startup, credential drop and service logic are unchanged.
None of these synthetic bytes emulate a vendor kernel.
"""
from pathlib import Path
import re
import sys

src = Path(sys.argv[1]).resolve()
assert src != Path(__file__).resolve().parent.parent
# Guard the single production boundary, including size-only queries.
calls = [(p.name, name) for p in src.rglob("*.go") if not p.name.endswith("_test.go")
         for name in re.findall(r"\b(?:[FfLl]?[Gg]etxattr|SYS_[FL]?GETXATTR)\b", p.read_text(encoding="utf-8"))]
assert calls == [("managed_linux.go", "Fgetxattr")], calls
path = src / "managed_policy.go"
text = path.read_text(encoding="utf-8")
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
text = transport.read_text(encoding="utf-8")
needle = "return unix.Fgetxattr(fd, key, buf)"
assert text.count(needle)==1
gate = "if managedStorage {\n\t\trequire(key == ugSelf || key == accessACL)"
assert text.count(gate) == 1
text = text.replace(gate, "auditRead(key, c.stage != &storageCode)\n\t" + gate)
transport.write_text(text.replace(needle, "return phaseFixtureRead(fd, key, buf)"))
# The preview child has intentionally private output. Propagate only the
# count of verified direct calls, never arbitrary subprocess output.
handoff = src / "managed_handoff_linux.go"
text = handoff.read_text(encoding="utf-8")
needle = 'panic("service precheck failed")\n\t}'
assert text.count(needle) == text.count('if _, err := cmd.Output();') == 1
text = text.replace('if _, err := cmd.Output();','if out, err := cmd.Output();')
text = text.replace(needle, needle + """ else {
        count := bytes.Count(out, []byte("LAB_CALL PREVIEW "))
        require(count > 0 && !bytes.Contains(out, []byte("LAB_FORBIDDEN")))
        for range count {
            os.Stdout.WriteString("LAB_CALL PREVIEW DIRECT\\n")
        }
    }""")
handoff.write_text(text)
adapter = Path(__file__).with_name("phase_transport.go.in")
(src/"phase_fixture_linux.go").write_bytes(adapter.read_bytes())

# Surface only the test image's direct-call counter from both optional
# subprocesses. Non-zero exit codes, including the tripwire, stay intact.
outputs=src/"managed_outputs_linux.go"
text=outputs.read_text(encoding="utf-8")
needle="if e := cmd.Run(); e != nil {"
assert text.count(needle)==1
text=text.replace(needle,"cmd.Stdout = os.Stdout\n\t"+needle)
# Synthetic errno injection in the disposable image only. After the first
# real create denial and fchown we can also test safe rollback.
needle='fd, e := unix.Openat(dir, ".", unix.O_TMPFILE'
assert text.count(needle)==1
outputs.write_text(text.replace(needle, """
    if _, e := os.Stat("/backups/test-space"); e == nil {
        return outputError(unix.ENOSPC)
    }
    if _, e := os.Stat("/backups/test-quota"); e == nil {
        var before unix.Stat_t
        must(unix.Fstat(dir,&before))
        if before.Uid==1000 { return outputError(unix.EDQUOT) }
    }
    """+needle))
