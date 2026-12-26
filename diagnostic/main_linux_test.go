package main

import (
	"golang.org/x/sys/unix"
	"strings"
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
	for _, prefix := range []string{".layolink-new-", ".layolink-empty-"} {
		tag := prefix + strings.Repeat("a", 32)
		if !tagPattern.MatchString(tag) || tagPattern.MatchString(tag+"a") || tagPattern.MatchString(prefix) {
			t.Fatal("tag")
		}
	}
}
