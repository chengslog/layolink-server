//go:build linux || windows

package main

import (
	"crypto/sha256"
	"encoding/binary"
	"sort"
	"strings"
	"syscall"
)

const accessACL = "system.posix_acl_access"
const defaultACL = "system.posix_acl_default"

const (
	ugBit           = "ug.archive_bit"
	ugVersion       = "ug.archive_version"
	ugTime          = "ug.create_time"
	ugVolumeVersion = "ug.archive_version_volume"
	ugSelf          = "system.ugacl_self"
	ugMerged        = "system.ugacl_inherit"
	ugPseudo        = "system.ugacl_pseudo_inherit_only"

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

// Only decoded, explicit restrictions are relevant here. Backup counters,
// missing metadata and unrecognized layouts confer no rights. A direct
// permission record, when present, must pass its own independent check.
func managedBits(raw []byte) (uint32, bool) {
	if len(raw) != 4 {
		return 0, true
	}
	bits := binary.LittleEndian.Uint32(raw)
	return bits, bits&(ugReadOnly|ugGroupOwner) == 0
}

func absentUG(err error) bool { return err == syscall.ENODATA || err == syscall.EOPNOTSUPP }
func unavailableView(err error) bool {
	return absentUG(err) || err == syscall.EACCES || err == syscall.EPERM
}

// Bootstrap code reports a fixed startup stage. Later atomic writes use
// a private stage per invocation so concurrent requests never update the
// startup diagnostic or share state with another operation.
type aclInspection struct{ stage *string }

// This reader is used ONLY by the explicitly selected NAS-managed entry.
// The administrator controls all out-of-process sharing and inheritance.
// Never read a user attribute value or treat its name as a permission.
// Unsupported *known* foreign ACL encodings remain outside this profile.
// Hold the actual POSIX ACLs and directly readable UG ACL stable across
// identities. Optional virtual projections can legitimately differ by
// caller. Check each observable projection independently, without making
// successful access to it a prerequisite for the service.
func (c aclInspection) readManagedMetadata(keys []string, outer bool, role string, read func(string, []byte) (int, error)) phaseReceipt {
	keys = append([]string(nil), keys...)
	sort.Strings(keys)
	h := sha256.New()
	listed := map[string]bool{}
	for _, k := range keys {
		*c.stage = role + "_ATTR_UNKNOWN"
		if k == "" {
			continue
		}
		require(!listed[k])
		listed[k] = true
		switch k {
		case accessACL, defaultACL, ugSelf:
			proofField(h, []byte(k))
		case ugBit, ugVersion, ugVolumeVersion, ugTime, ugMerged, ugPseudo:
			// Fixed optional metadata. No version, time or arbitrary value read.
		case "user.NTACL", "user.rsync.%aacl", "user.rsync.%dacl":
			require(false)
		default:
			suffix, ok := strings.CutPrefix(k, "user.")
			require(ok && suffix != "")
		}
	}
	c.checkUGViews(listed, outer, role, func(key string, buf []byte) (int, error) {
		n, err := read(key, buf)
		if err == nil {
			require(n >= 0 && n <= len(buf))
		}
		if key == ugSelf && err == nil && n > 0 {
			proofField(h, buf[:n])
		}
		return n, err
	})
	return phaseReceipt(h.Sum(nil))
}

func (c aclInspection) checkUGViews(listed map[string]bool, outer bool, role string, read func(string, []byte) (int, error)) {
	buf := make([]byte, 65536)
	defer clear(buf)
	*c.stage = role + "_UG_FLAGS"
	n, e := read(ugBit, buf)
	var bits uint32
	if e == nil {
		b, ok := managedBits(buf[:n])
		require(ok)
		bits = b
	} else {
		require(unavailableView(e))
	}

	// In the upstream kernel (fs/namei.c, fs/kmugacl/ugacl_module_lib.c)
	// a pseudo view can describe what *would* be inherited even when
	// the Linux-mode parent does not initialize child UG ACLs. It is
	// not an effective grant. Require both actual views to be explicitly
	// unsupported and decoded inactive flags before making that distinction.
	potentialOnly := e == nil && n == 4 && bits&(ugInherits|ugHasACL|ugEnabled) == 0 &&
		!listed[ugSelf] && !listed[ugMerged]
	// The self view represents an actual ACL. Never downgrade an advertised
	// direct record to absent or accept a denial of access to that record.
	// A potential-inheritance projection is also available on Linux-mode
	// objects and can be denied independently of actual file operations.
	for i, key := range []string{ugSelf, ugMerged, ugPseudo} {
		*c.stage = role + []string{"_UG_SELF", "_UG_MERGED", "_UG_PSEUDO"}[i]
		n, e = read(key, buf)
		if key != ugPseudo && e != syscall.EOPNOTSUPP {
			potentialOnly = false
		}
		expectedSelf := key == ugSelf && (listed[ugSelf] || bits&ugHasACL != 0)
		if e != nil {
			if key == ugSelf {
				require(!expectedSelf && absentUG(e))
			} else {
				require(unavailableView(e))
			}
			continue
		}
		if n == 0 {
			require(!expectedSelf)
			continue
		}
		if key == ugPseudo && potentialOnly {
			// Check each newly created node's actual owner, mode and
			// inherited grants independently before storing anything.
			continue
		}
		// Apply the same conservative grant ceiling to both callers.
		// A currently hidden projection does not excuse an unsafe visible one.
		require(managedACE(buf[:n], outer && key != ugPseudo))
	}
}
