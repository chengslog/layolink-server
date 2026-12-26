package main

import (
	"golang.org/x/sys/unix"

	"testing"
)

func TestClasses(t *testing.T) {
	for _, tc := range []struct {
		u, g, m uint32
		want    string
	}{
		{0, 0, 0755, "NEW"}, {0, 0, 0700, "MODE"}, {1000, 1000, 0700, "OWNED"}, {1000, 1000, 0755, "MODE"}, {1000, 0, 0700, "OWNER"},
	} {
		if classify(unix.Stat_t{Uid: tc.u, Gid: tc.g, Mode: tc.m | unix.S_IFDIR}) != tc.want {
			t.Fatal("metadata class")
		}
	}
	if classify(unix.Stat_t{Mode: unix.S_IFLNK}) != "TYPE" {
		t.Fatal("link")
	}
	for key, want := range map[string]string{"system.posix_acl_access": "POSIX_ACCESS", "system.ugreen_acl": "SYSTEM_VENDOR_ACL", "user.myACLsecret": "USER_ACL_OTHER", "user.mysecret": "USER_OTHER", "security.NTACL": "NT_ACL", "system.posix_acl_default": "POSIX_DEFAULT"} {
		if category(key) != want {
			t.Fatal("class")
		}
	}
}
