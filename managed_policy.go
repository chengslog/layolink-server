//go:build linux || windows

package main

import (
	"crypto/sha256"
	"encoding/binary"
	stdhash "hash"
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
)

// Direct record layout per UGREEN kernel-6.12 c75c5abd, include/uapi/linux/ugacl.h.
// This is the NAS-managed entry's *direct* record only. The kernel's self
// view can include entries explicitly excluded from the current object.
// Never use propagation settings or ancestor levels to predict permissions.
func managedACE(raw []byte, outer bool) bool { return directACE(raw, outer, sha256.New()) == "" }

// Do not label a malformed or unsupported record as an observed grant.
func directACE(raw []byte, outer bool, h stdhash.Hash) string {
	le := binary.LittleEndian
	if len(raw) < 24 || (len(raw)-4)%20 != 0 || le.Uint32(raw) != 1 {
		return "FORMAT"
	}
	for b := raw[4:]; len(b) > 0; b = b[20:] {
		// Exclude template-only entries. Only fields of a grant on THIS
		// object enter the handoff receipt. No comparison of rule flags.
		if b[8]&1 != 0 {
			continue
		}
		tag, perm, id := le.Uint16(b), le.Uint32(b[4:]), le.Uint32(b[12:])
		if le.Uint16(b[2:]) != 0 || le.Uint16(b[10:]) != 0 || perm&^0x7fcf != 0 {
			return "FORMAT"
		}
		if tag&3 != 2 {
			return "UNSUPPORTED"
		}
		subject := tag &^ 3
		switch subject {
		case 4, 8:
			if id == ^uint32(0) {
				return "FORMAT"
			}
		case 16, 32, 64, 128:
			if id != ^uint32(0) {
				return "FORMAT"
			}
		default:
			return "UNSUPPORTED"
		}
		proofField(h, b[:2])
		proofField(h, b[4:8])
		proofField(h, b[12:16])
		if subject == 4 && (id == 0 || id == 1000) {
			continue
		}
		// Read/list/traverse of the outer directory only. Parent DELETE_CHILD
		// and child DELETE are separate capabilities in the UG kernel.
		if perm != 0 && (!outer || perm&^0x1c5 != 0) {
			return "GRANT"
		}
	}
	return ""
}

// A single direct-attribute boundary serves initial startup, preview,
// reopen, health checks and atomic file writes. The managed mode does not
// even make size-only queries to inherited, default or archive interfaces.
// Names returned by listxattr are not evidence of an effective permission.
type aclInspection struct{ stage *string }

func (c aclInspection) readManagedMetadata(keys []string, outer bool, role string, read func(string, []byte) (int, error)) phaseReceipt {
	h := sha256.New()
	listed := false
	for _, k := range keys {
		*c.stage = role + "_ATTR_UNKNOWN"
		switch k {
		case "", accessACL, defaultACL, "user.rsync.%dacl", ugBit, ugVersion, ugVolumeVersion, ugTime, ugMerged, ugPseudo:
			continue
		case ugSelf:
			require(!listed)
			listed = true
		case "user.NTACL", "user.rsync.%aacl":
			require(false)
		default:
			suffix, ok := strings.CutPrefix(k, "user.")
			require(ok && suffix != "")
		}
	}
	where := role + "_UG_SELF"
	*c.stage = where
	buf := make([]byte, 65536)
	defer clear(buf)
	n, e := read(ugSelf, buf)
	if e != nil {
		if !listed && (e == syscall.ENODATA || e == syscall.EOPNOTSUPP) {
			return phaseReceipt(h.Sum(nil))
		}
		c.stop(where, ugReadFailure(e))
	}
	if n < 0 || n > len(buf) {
		c.stop(where, "SIZE")
	}
	if n == 0 {
		if listed {
			c.stop(where, "MISSING")
		}
	} else if reason := directACE(buf[:n], outer, h); reason != "" {
		c.stop(where, reason)
	}
	return phaseReceipt(h.Sum(nil))
}

// Stop codes contain only a fixed check location and a fixed reason.
func ugReadFailure(err error) string {
	switch err {
	case syscall.EACCES, syscall.EPERM:
		return "DENIED"
	case syscall.ENODATA, syscall.EOPNOTSUPP:
		return "MISSING"
	case syscall.EIO, syscall.EROFS, syscall.ESTALE, syscall.ENODEV, syscall.ENXIO:
		return "IO"
	case syscall.ENOSPC, syscall.EDQUOT, syscall.ENOMEM:
		return "RESOURCE"
	case syscall.ERANGE, syscall.E2BIG, syscall.EOVERFLOW:
		return "SIZE"
	case syscall.EINVAL, syscall.ENOSYS, syscall.ENOTTY, syscall.EBADMSG:
		return "UNSUPPORTED"
	}
	return "READ"
}

func (c aclInspection) stop(where, reason string) {
	*c.stage = where + "_" + reason
	panic("storage policy")
}
