//go:build linux || windows

package main

import (
	"crypto/sha256"
	"encoding/binary"
	"sort"
	"syscall"
)

const accessACL = "system.posix_acl_access"
const defaultACL = "system.posix_acl_default"

const (
	ugBit     = "ug.archive_bit"
	ugVersion = "ug.archive_version"
	ugTime    = "ug.create_time"
	ugSelf    = "system.ugacl_self"
	ugMerged  = "system.ugacl_inherit"
	ugPseudo  = "system.ugacl_pseudo_inherit_only"

	ugReadOnly   = 1 << 5
	ugInherits   = 1 << 6
	ugGroupOwner = 1 << 7
	ugHasACL     = 1 << 8
	ugEnabled    = 1 << 9
)

// UGREEN kernel-6.12 c75c5abd, include/uapi/linux/{stat,ugacl}.h.
// This recognizes a deliberately small subset, not an effective-access
// evaluator. No deny ordering, group membership or owner substitution is
// inferred. A visible grant to others on a private or inheritable object
// cannot be overruled by a NAS administrator's delegation.
func managedACE(raw []byte, outer bool) bool {
	le := binary.LittleEndian
	if len(raw) < 24 || (len(raw)-4)%20 != 0 || le.Uint32(raw) != 1 {
		return false
	}
	for b := raw[4:]; len(b) > 0; b = b[20:] {
		tag, perm, flags, id := le.Uint16(b), le.Uint32(b[4:]), le.Uint16(b[8:]), le.Uint32(b[12:])
		if le.Uint16(b[2:]) != 0 || le.Uint16(b[10:]) != 0 || perm&^0x7fcf != 0 ||
			flags&^15 != 0 || flags&1 != 0 && flags&6 == 0 || tag&3 != 2 {
			return false
		}
		subject := tag &^ 3
		switch subject {
		case 4, 8:
			if id == ^uint32(0) {
				return false
			}
		case 16, 32, 64, 128:
			if id != ^uint32(0) {
				return false
			}
		default:
			return false
		}
		// The published set_default_ugacl also emits NO_PROPAGATE
		// alone for the creating user. Never generalize that to groups.
		if subject == 4 && (id == 0 || id == 1000) {
			continue
		}
		// Read/list/traverse of the outer directory only. Parent DELETE_CHILD
		// and child DELETE are separate capabilities in the UG kernel.
		if perm != 0 && (!outer || flags != 0 || perm&^0x1c5 != 0) {
			return false
		}
	}
	return true
}

func managedBits(raw []byte) (uint32, bool) {
	if len(raw) != 4 {
		return 0, false
	}
	bits := binary.LittleEndian.Uint32(raw)
	if bits&^0x7ff != 0 || bits&(ugReadOnly|ugGroupOwner) != 0 ||
		bits&(ugHasACL|ugInherits) != 0 && bits&ugEnabled == 0 {
		return 0, false
	}
	return bits, true
}

func absentUG(err error) bool { return err == syscall.ENODATA || err == syscall.EOPNOTSUPP }

// Query the three fixed kernel views even if listxattr omits virtual views.
// No arbitrary user-defined value, share metadata value or ID is logged.
// An ordinary Linux mount may lack the provider entirely. An active UGACL
// provider with a missing, unreadable or inconsistent view is not delegated.
func readManagedMetadata(keys []string, outer bool, role string, read func(string, []byte) (int, error)) phaseReceipt {
	// Compare the same fixed metadata across identities, including virtual
	// projections that can change without an inode ctime change. Neither
	// opaque values nor arbitrary keys are read or included in the receipt.
	keys = append([]string(nil), keys...)
	sort.Strings(keys)
	h := sha256.New()
	listed := map[string]bool{}
	ug := false
	for _, k := range keys {
		storageCode = role + "_ATTR_UNKNOWN"
		if k == "" {
			continue
		}
		require(!listed[k])
		listed[k] = true
		switch k {
		case accessACL, defaultACL:
		case ugBit, ugVersion, ugTime, ugSelf, ugMerged, ugPseudo:
			ug = true
		default:
			require(false)
		}
		proofField(h, []byte(k))
	}
	checkUGViews(listed, ug, outer, role, func(key string, buf []byte) (int, error) {
		n, err := read(key, buf)
		proofField(h, []byte(key))
		switch err {
		case nil:
			require(n >= 0 && n <= len(buf))
			proofField(h, []byte{1})
			proofField(h, buf[:n])
		case syscall.ENODATA:
			proofField(h, []byte{2})
		case syscall.EOPNOTSUPP:
			proofField(h, []byte{3})
		}
		return n, err
	})
	return phaseReceipt(h.Sum(nil))
}

func checkUGViews(listed map[string]bool, ug, outer bool, role string, read func(string, []byte) (int, error)) {
	buf := make([]byte, 65536)
	storageCode = role + "_UG_FLAGS"
	n, e := read(ugBit, buf)
	var bits uint32
	if e == nil {
		b, ok := managedBits(buf[:n])
		require(ok)
		bits = b
		ug = true
	} else {
		require(!ug && absentUG(e))
	}
	active := bits&ugEnabled != 0
	for i, key := range []string{ugSelf, ugMerged, ugPseudo} {
		storageCode = role + []string{"_UG_SELF", "_UG_MERGED", "_UG_PSEUDO"}[i]
		n, e = read(key, buf)
		expected := listed[key] || (key == ugSelf && bits&ugHasACL != 0) || (key == ugMerged && active) || (key == ugPseudo && ug)
		if e != nil {
			require(!expected && absentUG(e))
			continue
		}
		// Empty pseudo-inheritance is a real successful empty projection.
		// It is never positive evidence of SMB or service rights.
		if n == 0 {
			require(key == ugPseudo || !expected)
			continue
		}
		require(ug && managedACE(buf[:n], outer && key != ugPseudo))
		if key == ugSelf {
			require(bits&ugHasACL != 0)
		}
		if key == ugMerged {
			require(active)
		}
	}
}
