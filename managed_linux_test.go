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
		{18, 4, 2, none, false, false}, {6, 1, 4, 22000, false, false},
		{18, 0x2000, 0, none, false, false}, {6, 0x1000, 0, 23000, false, false},
		{34, 4, 6, none, false, false}, {66, 0x800, 0, none, false, false},
		{5, 2, 0, 1000, false, false}, {7, 4, 0, 1000, false, false},
		{6, 0x80000000, 0, 1000, false, false}, {6, 4, 0x10, 1000, false, false},
		{6, 0, 1, 1000, false, false}, {6, 1, 0, none, false, false},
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
	for flags, ok := range map[uint32]bool{0: true, 3: true, 0x1f: true, 0x340: true, 0x80: false, 0x20: false, 0x100: true, 0x40: true, 0x800: true} {
		raw := binary.LittleEndian.AppendUint32(nil, flags)
		if _, got := managedBits(raw); got != ok {
			t.Fatal("archive flags")
		}
	}
	if got, ok := managedBits([]byte{1}); !ok || got != 0 {
		t.Fatal("short flags")
	}
	t.Log("synthetic UG v1 self, merged and inheritance masks, parent/child delete, grant, owner and unknown-bit checks")
}

func TestManagedNamesBeforeValues(t *testing.T) {
	for _, keys := range [][]string{
		{ugBit, "user.NTACL"}, {"user.rsync.%aacl"}, {"user.rsync.%dacl"}, {"security.NTACL"},
		{"ug.archive_bIt"}, {ugBit, ugBit}, {"system.opaque_acl"}, {"User.marker"}, {"user."},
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

func TestManagedOpaqueAndProjectionMatrix(t *testing.T) {
	// All names and payloads are generated locally. No user value may
	// reach the parser, including aliases that resemble a kernel key.
	for _, outer := range []bool{true, false} {
		var control phaseReceipt
		for i, projectionErr := range []error{nil, unix.EACCES, unix.EPERM, unix.ENODATA, unix.EOPNOTSUPP} {
			for _, archiveErr := range []error{nil, unix.EACCES, unix.ENODATA, unix.EOPNOTSUPP} {
				for _, role := range []string{"A", "B"} {
					calls := 0
					receipt := aclInspection{&storageCode}.readManagedMetadata([]string{ugBit, ugVersion, "user.synthetic_acl", "user.synthetic", "user.ug.archive_bit"}, outer, role, func(k string, b []byte) (int, error) {
						calls++
						switch k {
						case ugBit:
							if archiveErr != nil {
								return -1, archiveErr
							}
							binary.LittleEndian.PutUint32(b, 19)
							return 4, nil
						case ugSelf, ugMerged:
							return -1, unix.EOPNOTSUPP
						case ugPseudo:
							if projectionErr != nil {
								return -1, projectionErr
							}
							return 0, nil
						default:
							t.Fatal("unexpected value read")
							return -1, unix.EIO
						}
					})
					if calls != 4 {
						t.Fatal("missing direct or optional check")
					}
					if i == 0 {
						control = receipt
					}
					if control != receipt {
						t.Fatal("optional projections incorrectly bound to service identity")
					}
				}
			}
		}
	}
	t.Log("opaque user attributes left unread, independent permission projections screened on each side")
}

func TestManagedIndependentKernelViews(t *testing.T) {
	// Synthetic observations; these are never evidence of the actual NAS flags.
	for _, tt := range []struct {
		name  string
		flags uint32
		view  []byte
		err   error
		stop  string
	}{
		{"inactive archive with empty projection", 0x13, nil, nil, ""},
		{"inactive archive with hypothetical read for other", 0x13, simulatedACE(18, 4, 2, ^uint32(0)), nil, ""},
		{"active archive with inherited read for other", ugEnabled, simulatedACE(18, 4, 2, ^uint32(0)), nil, "A_UG_PSEUDO"},
		{"inheritance flag with read for other", ugInherits, simulatedACE(18, 4, 2, ^uint32(0)), nil, "A_UG_PSEUDO"},
		{"inactive archive with unusable projection", 0x13, nil, unix.EPERM, ""},
		{"active archive with unsupported combined view", ugEnabled, nil, nil, ""},
		{"I/O error not a projection denial", 0x13, nil, unix.EIO, "A_UG_PSEUDO"},
		{"archive flags with missing self", ugEnabled | ugHasACL, nil, nil, "A_UG_SELF"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			defer func() {
				stopped := recover() != nil
				if stopped != (tt.stop != "") || stopped && storageCode != tt.stop {
					t.Fatal("unexpected projection result")
				}
			}()
			aclInspection{&storageCode}.checkUGViews(map[string]bool{ugBit: true, ugVersion: true}, true, "A", func(k string, b []byte) (int, error) {
				switch k {
				case ugBit:
					binary.LittleEndian.PutUint32(b, tt.flags)
					return 4, nil
				case ugSelf, ugMerged:
					return -1, unix.EOPNOTSUPP
				case ugPseudo:
					return copy(b, tt.view), tt.err
				}
				t.Fatal("unexpected attribute")
				return -1, unix.EIO
			})
		})
	}
}
