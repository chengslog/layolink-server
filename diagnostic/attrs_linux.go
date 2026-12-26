package main

import (
	"fmt"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

// Exact key -> fixed observation only. No policy is authorized by this map.
// UG kernel c75c5ab include/uapi/linux/{ugacl,xattr}.h, UG Samba 6277e28
// librpc/idl/xattr.idl and source3/smbd/posix_acls.c, rsync 61e00a2 xattrs.c.
// OBS_ are field reports, not an ABI (see NOTES.md). Never read their values.
var known = map[string]string{
	"system.ugacl_self":                "UG_SELF",
	"system.ugacl_inherit":             "UG_INHERIT",
	"system.ugacl_pseudo_inherit_only": "UG_PSEUDO",
	"ug.archive_bit":                   "UG_BIT",
	"ug.archive_version":               "UG_VER",
	"ug.archive_version_volume":        "UG_VOL_VER",
	"ug.create_time":                   "UG_TIME",
	"trusted.ugacl_status":             "UG_STATUS",
	"trusted.ugacl_version":            "UG_ACL_VER",
	accessACL:                          "PX_ACCESS", defaultACL: "PX_DEFAULT",
	"security.NTACL":                       "SMB_SECURITY_ACL",
	"user.NTACL":                           "SMB_USER_ACL",
	"user.SAMBA_PAI":                       "SMB_PAI",
	"user.DOSATTRIB":                       "SMB_DOS3",
	"user.DosAttrib":                       "SMB_DOS",
	"user.DosEAs":                          "SMB_EAS",
	"user.DosStreams":                      "SMB_STREAMS",
	"user.rsync.%aacl":                     "RS_ACCESS",
	"user.rsync.%dacl":                     "RS_DEFAULT",
	"user.rsync.%stat":                     "RS_STAT",
	"user.allow_only_admin_recycle.status": "OBS_RECYCLE",
	"user.data_check.status":               "OBS_CHECK",
	"user.network_places_hide.status":      "OBS_PLACES",
	"user.no_permission_hide.status":       "OBS_HIDE",
	"user.share_folder_key.type":           "OBS_SHARE",
	"security.selinux":                     "LSM_LABEL",
	"system.nfs4_acl":                      "NFS4_ACL",
	"system.nfs4acl":                       "NFS4_ALT",
	"system.richacl":                       "RICH_ACL",
}

const (
	noFinding = 0
	pending   = 1
	blocked   = 2
)

func listClass(k string) string {
	if c, ok := known[k]; ok {
		return c
	}
	// Retain only which previous coarse bucket still has an unrecognized key.
	// A near miss, a differently cased name and *all* other suffixes stay unknown.
	ns, part, _ := strings.Cut(strings.ToLower(k), ".")
	if ns == "user" {
		if strings.Contains(part, "acl") {
			return "X_USER_ACL"
		}
		return "X_USER"
	}
	return "X_OTHER"
}
func attrSummary(fd int, outer bool) (string, int) {
	buf := make([]byte, 65536)
	n, e := unix.Flistxattr(fd, buf)
	if e != nil || n < 0 || n > len(buf) || (n > 0 && buf[n-1] != 0) {
		return "NAMES_UNTESTED UNKNOWN_UNTESTED POSIX_UNTESTED", pending
	}
	seen := map[string]bool{}
	sev := noFinding
	px := "POSIX_NOT_LISTED"
	unknown := "UNKNOWN_NO"
	for key := range strings.SplitSeq(string(buf[:n]), "\x00") {
		if key == "" {
			continue
		}
		c := listClass(key)
		seen[c] = true
		if _, ok := known[key]; !ok {
			unknown = "UNKNOWN_YES"
		}
		if key != accessACL && key != defaultACL {
			sev = max(sev, pending)
			continue
		}
		// The only payloads allowed in memory are the two kernel POSIX ACLs
		// needed to apply v1.3.21's effective-mask and traversal rules locally.
		raw := make([]byte, 65536)
		size, err := unix.Fgetxattr(fd, key, raw)
		if err != nil || size <= 0 || size > len(raw) {
			if px != "POSIX_STOP" {
				px = "POSIX_UNTESTED"
			}
			sev = max(sev, pending)
			continue
		}
		other := uint16(0)
		if outer || key == defaultACL {
			other = 5
		}
		if !safeACL(raw[:size], 7, other) || (outer && key == accessACL && !serviceTraversal(raw[:size])) {
			px = "POSIX_STOP"
			sev = blocked
		} else if px == "POSIX_NOT_LISTED" {
			px = "POSIX_RULES_OK"
		}
		clear(raw)
	}
	var parts []string
	for k := range seen {
		parts = append(parts, k)
	}
	sort.Strings(parts)
	if len(parts) == 0 {
		parts = []string{"NONE"}
	}
	return strings.Join(parts, "+") + " " + unknown + " " + px, sev
}

func probeResult(n int, e error) (string, int) {
	switch e {
	case nil:
		if n > 0 {
			return "PRESENT", pending
		}
		if n == 0 {
			return "ZERO", pending
		}
	case unix.ENODATA:
		return "NO_DATA", noFinding
	case unix.EOPNOTSUPP:
		return "UNSUPPORTED", noFinding
	case unix.EACCES, unix.EPERM:
		return "DENIED", pending
	}
	return "UNTESTED", pending
}

// Query the three stable interfaces independently of listxattr. A zero-size
// buffer never copies an ACE, owner or other value out of the kernel.
func queryViews(fd int, role string) int {
	sev := noFinding
	line := role + " VIEWS"
	for _, key := range []string{"system.ugacl_self", "system.ugacl_inherit", "system.ugacl_pseudo_inherit_only"} {
		n, e := unix.Fgetxattr(fd, key, nil)
		val, s := probeResult(n, e)
		line += " " + known[key] + "=" + val
		sev = max(sev, s)
	}
	fmt.Println(line)
	return sev
}
