package main

import (
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDedicatedMount(t *testing.T) {
	const table = "71 10 8:1 /NAS/project/Apps /apps rw,nosuid - ext4 /dev/device rw,relatime\n"
	if !matchingMount(table, "71", "Apps") || matchingMount(table, "10", "Apps") || matchingMount(table, "71", "backups") {
		t.Fatal("mount identity")
	}
	for from, to := range map[string]string{"project/Apps": "other", "/apps": "/apps/foo", "rw,nosuid": "ro", "rw,relatime": "ro", "ext4": "nfs"} {
		if matchingMount(strings.ReplaceAll(table, from, to), "71", "Apps") {
			t.Fatal(from)
		}
	}
}

func TestInitializeOwner(t *testing.T) {
	for _, tc := range []struct {
		name          string
		first, second int
		want          []int
	}{
		{"writable", 0, 0, nil},
		{"unknown", 1, 0, nil},
		{"race", denied, 0, nil},
		{"success", denied, 0, []int{1000}},
		{"rollback", denied, 1, []int{1000, 0}},
		{"new-data", denied, 1, []int{1000}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var writes []int
			var st unix.Stat_t
			calls := 0
			inspect := func(uid uint32) (unix.Stat_t, bool) {
				return st, uid == st.Uid && !(tc.name == "new-data" && calls == 2)
			}
			probe := func() int {
				calls++
				if tc.name == "race" {
					st.Ctim.Sec++
				}
				if calls == 1 {
					return tc.first
				}
				return tc.second
			}
			initializeOwner(inspect, probe, func(uid int) error {
				writes = append(writes, uid)
				st.Uid = uint32(uid)
				return nil
			})
			if !slices.Equal(writes, tc.want) {
				t.Fatal(writes)
			}
		})
	}
}
