package main

import (
	"encoding/binary"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestExactKeysOnly(t *testing.T) {
	classes := map[string]bool{}
	for k, c := range known {
		if classes[c] || strings.Contains(c, ".") || strings.Contains(c, "/") || listClass(k) != c {
			t.Fatal("non-unique observation")
		}
		classes[c] = true
		for _, variant := range []string{k + ".other", strings.ToUpper(k), "x" + k, k + "_test"} {
			if !strings.HasPrefix(listClass(variant), "X_") {
				t.Fatal("near match accepted")
			}
		}
	}
	for k, c := range map[string]string{
		"ug.archive_bit": "UG_BIT", "ug.archive_version": "UG_VER", "ug.create_time": "UG_TIME",
		"system.ugacl_self": "UG_SELF", "system.ugacl_inherit": "UG_INHERIT", "system.ugacl_pseudo_inherit_only": "UG_PSEUDO",
		"user.rsync.%aacl": "RS_ACCESS", "user.rsync.%dacl": "RS_DEFAULT", "user.rsync.%stat": "RS_STAT",
		"user.allow_only_admin_recycle.status": "OBS_RECYCLE", "user.data_check.status": "OBS_CHECK",
		"user.ug.*": "X_USER", "user.ug.secret_acl": "X_USER_ACL", "ug.some": "X_OTHER", "ug.archive_bit\x01": "X_OTHER",
		"user.NTACL": "SMB_USER_ACL", "user.ntacl": "X_USER_ACL", "user.DosAttrib": "SMB_DOS", "user.SAMBA_PAI": "SMB_PAI",
	} {
		if listClass(k) != c {
			t.Fatal("bad class")
		}
	}
}
func TestViews(t *testing.T) {
	for _, tc := range []struct {
		n      int
		e      error
		result string
		sev    int
	}{
		{0, nil, "ZERO", pending}, {24, nil, "PRESENT", pending}, {-1, unix.EOPNOTSUPP, "UNSUPPORTED", noFinding},
		{-1, unix.ENODATA, "NO_DATA", noFinding}, {-1, unix.EPERM, "DENIED", pending}, {-1, unix.EIO, "UNTESTED", pending},
	} {
		r, s := probeResult(tc.n, tc.e)
		if r != tc.result || s != tc.sev {
			t.Fatal("view")
		}
	}
}
func TestEffectiveMaskAndClasses(t *testing.T) {
	for _, tc := range []struct {
		u, g, m uint32
		want    string
	}{{0, 0, 0755, "NEW"}, {0, 0, 0700, "MODE"}, {1000, 1000, 0700, "OWNED"}, {1000, 1000, 0755, "MODE"}, {1000, 0, 0700, "OWNER"}} {
		if classify(unix.Stat_t{Uid: tc.u, Gid: tc.g, Mode: tc.m | unix.S_IFDIR}) != tc.want {
			t.Fatal("metadata class")
		}
	}
	if classify(unix.Stat_t{Mode: unix.S_IFLNK}) != "TYPE" {
		t.Fatal("link")
	}
	acl := make([]byte, 44)
	le := binary.LittleEndian
	le.PutUint32(acl, 2)
	for j, fields := range [][3]uint32{{1, 7, ^uint32(0)}, {2, 7, 1000}, {4, 5, ^uint32(0)}, {16, 5, ^uint32(0)}, {32, 5, ^uint32(0)}} {
		p := acl[4+j*8:]
		le.PutUint16(p, uint16(fields[0]))
		le.PutUint16(p[2:], uint16(fields[1]))
		le.PutUint32(p[4:], fields[2])
	}
	if !safeACL(acl, 7, 5) || !serviceTraversal(acl) || safeACL(acl, 7, 0) {
		t.Fatal("allowed ACL")
	}
	le.PutUint16(acl[30:], 7)
	if safeACL(acl, 7, 5) {
		t.Fatal("writable")
	}
}
