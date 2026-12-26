package main

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

func simulatedACE(tag uint16, perm uint32, flags uint16, id uint32) []byte {
	raw := make([]byte, 24)
	le := binary.LittleEndian
	le.PutUint16(raw, 1)
	le.PutUint16(raw[4:], tag)
	le.PutUint32(raw[8:], perm)
	le.PutUint16(raw[12:], flags)
	le.PutUint32(raw[16:], id)
	return raw
}

func TestManagedKernelSubset(t *testing.T) {
	const none = ^uint32(0)
	for _, tt := range []struct {
		tag         uint16
		rights      uint32
		flags       uint16
		id          uint32
		root, child bool
	}{
		{6, 0x7fcf, 8, 1000, true, true}, {6, 0x7fcf, 6, 1000, true, true}, {6, 0x7fcf, 0, 0, true, true},
		{18, 0x1c5, 0, none, true, false}, {10, 5, 0, 1000, true, false},
		{18, 4, 2, none, true, false}, {6, 1, 4, 22000, true, false},
		{18, 0x2000, 0, none, false, false}, {6, 0x1000, 0, 23000, false, false},
		{34, 4, 6, none, true, false}, {66, 0x800, 0, none, false, false},
		{5, 2, 0, 1000, false, false}, {7, 4, 0, 1000, false, false},
		{6, 0x80000000, 0, 1000, false, false}, {6, 4, 0x10, 1000, true, true},
		{6, 0, 1, 1000, true, true}, {6, 1, 0, none, false, false},
		{0x1002, 4, 0, none, false, false}, {10, 2, 0, 1000, false, false},
	} {
		raw := simulatedACE(tt.tag, tt.rights, tt.flags, tt.id)
		if managedACE(raw, true) != tt.root || managedACE(raw, false) != tt.child {
			t.Fatal("unexpected rights decision")
		}
	}
	for _, right := range []uint32{2, 8, 0x200, 0x400, 0x800, 0x1000, 0x2000, 0x4000} {
		if managedACE(simulatedACE(6, right, 0, 23000), true) {
			t.Fatal("outsider mutation allowed")
		}
	}
	good := simulatedACE(6, 0x7fcf, 6, 1000)
	bad := simulatedACE(10, 0x2000, 6, 21111)
	if managedACE(append(good, bad[4:]...), true) {
		t.Fatal("later unsafe ACE ignored")
	}
	for i := 0; i < len(good); i++ {
		if managedACE(good[:i], false) {
			t.Fatal("truncation")
		}
	}
	for _, off := range []int{0, 2, 6, 14} {
		raw := append([]byte(nil), good...)
		raw[off] = 9
		if managedACE(raw, false) {
			t.Fatal("version or reserved field")
		}
	}
	t.Log("synthetic direct UG grants, replacement rights and protected object checks")
}

func TestManagedNamesBeforeValues(t *testing.T) {
	for _, keys := range [][]string{
		{ugBit, "user.NTACL"}, {"user.rsync.%aacl"}, {"security.NTACL"},
		{"ug.archive_bIt"}, {ugSelf, ugSelf}, {"system.opaque_acl"}, {"User.marker"}, {"user."},
	} {
		func() {
			defer func() {
				if recover() == nil || storageCode != "A_ATTR_UNKNOWN" {
					t.Fatal("unsupported ACL or invalid list accepted")
				}
			}()
			aclInspection{&storageCode}.readManagedMetadata(keys, true, "A", func(string, []byte) (int, error) { t.Fatal("premature read"); return 0, nil })
		}()
	}
	t.Setenv("NAS_MANAGED", "true")
	t.Setenv("LAYOLINK_STORAGE_MODE", "nas-managed")
	if managedStorage || managedEnrollment {
		t.Fatal("expected strict default")
	}
}

func TestManagedNoInheritanceReads(t *testing.T) {
	// A read of any synthetic view, even with a nil buffer, fails this
	// test. Enumeration can vary between callers without changing policy.
	var total, direct, other int
	for _, role := range []string{"A_OUT", "B_OUT", "A_PRE_OUT", "B_PRE_OUT", "A_MAKE", "B_MAKE",
		"A_RUN_OUT", "B_RUN_OUT", "A_IN", "B_IN", "PROBE_FILE", "PROBE_DIR", "NODE"} {
		for _, outer := range []bool{true, false} {
			var ref phaseReceipt
			for sample, keys := range [][]string{nil,
				{ugBit, ugVersion, "user.synthetic", "user.synthetic_acl"},
				{defaultACL, ugMerged, ugPseudo, ugBit, ugTime, ugVersion, ugVolumeVersion, "user.rsync.%dacl"},
				{ugBit, ugPseudo, ugMerged, defaultACL, defaultACL, "user.ug.archive_bit"},
			} {
				var stage string
				c := aclInspection{&stage}
				read := func(k string, p []byte) (int, error) {
					total++
					if k != ugSelf {
						other++
						t.Fatal("accessed a non-direct value")
					}
					direct++
					return -1, unix.EOPNOTSUPP
				}
				v := c.readManagedMetadata(keys, outer, role, read)
				v = c.directPOSIX(keys, true, outer, role, v, read)
				if sample == 0 {
					ref = v
				}
				if ref != v {
					t.Fatal("non-direct name changed the handoff")
				}
			}
		}
	}
	if total != 104 || direct != total || other != 0 {
		t.Fatal("unexpected read counts")
	}
	t.Logf("direct=%d inherited/default/archive/opaque=%d", direct, other)
}

func TestManagedSelfOnly(t *testing.T) {
	where := "A_IN"
	for _, tt := range []struct {
		name   string
		err    error
		listed bool
		ace    []byte
		stop   string
	}{
		{"direct read unavailable", unix.EOPNOTSUPP, false, nil, ""},
		{"declared direct not found", unix.ENODATA, true, nil, "MISSING"},
		{"empty declared record", nil, true, nil, "MISSING"},
		{"direct permission denied", unix.EACCES, false, nil, "DENIED"},
		{"direct I/O failure", unix.EIO, false, nil, "IO"},
		{"direct unsupported format", nil, true, []byte{1, 0, 0}, "FORMAT"},
		{"actual grant is dangerous", nil, true, simulatedACE(18, 4, 2, ^uint32(0)), "GRANT"},
		{"grant applies only outside current object", nil, true, simulatedACE(18, 4, 3, ^uint32(0)), ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stage := ""
			keys := []string{ugBit, ugMerged, ugPseudo, defaultACL}
			if tt.listed {
				keys = append(keys, ugSelf)
			}
			stopped := phasePanic(func() {
				aclInspection{&stage}.readManagedMetadata(keys, false, where, func(k string, b []byte) (int, error) {
					if k != ugSelf {
						t.Fatal("read outside direct policy")
					}
					return copy(b, tt.ace), tt.err
				})
			})
			if stopped != (tt.stop != "") || stopped && stage != where+"_UG_SELF_"+tt.stop {
				t.Fatal("wrong stage", stage)
			}
		})
	}
	var receipt phaseReceipt
	for i, flags := range []uint16{0, 2, 4, 6, 8, 14, 0xfffe} {
		stage := ""
		ace := simulatedACE(6, 0x7fcf, flags, 1000)
		binary.LittleEndian.PutUint32(ace[20:], uint32(i))
		if i != 0 {
			ace = append(ace, simulatedACE(18, 0x2000, 3, ^uint32(0))[4:]...)
		}
		got := aclInspection{&stage}.readManagedMetadata([]string{ugSelf}, false, where, func(k string, b []byte) (int, error) {
			if k != ugSelf {
				t.Fatal("unexpected read")
			}
			return copy(b, ace), nil
		})
		if i == 0 {
			receipt = got
		}
		if got != receipt {
			t.Fatal("rule propagation altered direct receipt")
		}
	}
}
