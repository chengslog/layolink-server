package main

import "encoding/binary"

const accessACL = "system.posix_acl_access"
const defaultACL = "system.posix_acl_default"

// Linux POSIX ACL xattr v2, little endian. Validate the canonical order,
// IDs and mask rather than treating a name containing "acl" as authority.
// maxOther bounds effective rights for all non-owner users and groups.
// A default ACL must also be safe if used as a new directory's access ACL.
func safeACL(raw []byte, owner, maxOther uint16) bool {
	le := binary.LittleEndian
	if len(raw) < 28 || (len(raw)-4)%8 != 0 || le.Uint32(raw) != 2 {
		return false
	}
	const none = ^uint32(0)
	var prev, mask, union uint16
	var last uint32
	group, named, masked := false, false, false
	for b := raw[4:]; len(b) > 0; b = b[8:] {
		tag, perm, id := le.Uint16(b), le.Uint16(b[2:]), le.Uint32(b[4:])
		if perm > 7 || tag < prev || (prev == 0 && tag != 1) {
			return false
		}
		if tag == 2 || tag == 8 {
			if id == none || (prev == tag && id <= last) {
				return false
			}
			named = true
		} else if id != none || prev == tag {
			return false
		}
		switch tag {
		case 1:
			if perm != owner {
				return false
			}
		case 2, 4, 8:
			if tag == 4 {
				group = true
			}
			union |= perm
		case 16:
			masked = true
			mask = perm
		case 32:
			if perm & ^maxOther != 0 {
				return false
			}
		default:
			return false
		}
		prev, last = tag, id
	}
	if prev != 32 || !group || (named && !masked) {
		return false
	}
	if masked {
		union &= mask
	}
	return union & ^maxOther == 0
}

// At the mount root the service is not the owner or a member of group
// zero. A named UID takes precedence over a matching GID, then other.
// Only call after validating the ACL encoding and canonical ordering.
func serviceTraversal(raw []byte) bool {
	le := binary.LittleEndian
	var user, group, other, mask uint16 = 8, 8, 0, 7
	for b := raw[4:]; len(b) > 0; b = b[8:] {
		tag, perm, id := le.Uint16(b), le.Uint16(b[2:]), le.Uint32(b[4:])
		switch {
		case tag == 2 && id == 1000:
			user = perm
		case tag == 8 && id == 1000:
			group = perm
		case tag == 16:
			mask = perm
		case tag == 32:
			other = perm
		}
	}
	if user != 8 {
		return user&mask == 5
	}
	if group != 8 {
		return group&mask == 5
	}
	return other == 5
}
