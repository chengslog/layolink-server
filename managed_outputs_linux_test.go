package main

import (
	"fmt"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

func TestManagedOutputProbeSafety(t *testing.T) {
	for _, tc := range []struct {
		first, second int
		changeAt      int
		want          ownerOutcome
		owners        []int
	}{
		{0, 0, 0, writableOwner, nil},
		{outputDenied, 0, 0, unverifiedOwner, nil},
		{outputFull, 0, 0, unverifiedOwner, nil},
		{outputQuota, 0, 0, unverifiedOwner, nil},
		{outputUnsupported, 0, 0, unverifiedOwner, nil},
		{outputPolicyBlocked, 0, 0, unverifiedOwner, nil},
		{denied, 0, 1, changedOwner, nil},
		{denied, 0, 2, reviewOwner, []int{1000}},
		{denied, outputQuota, 2, reviewOwner, []int{1000}},
		{denied, outputQuota, 0, restoredOwner, []int{1000, 0}},
		{denied, 0, 0, updatedOwner, []int{1000}},
	} {
		st := unix.Stat_t{Ino: 1}
		var changes []int
		at := 0
		got := initializeOwnerChecked(func(uid uint32) (unix.Stat_t, bool) { return st, uid == st.Uid },
			func() int {
				at++
				if at == tc.changeAt {
					st.Ino++
				}
				if at == 1 {
					return tc.first
				}
				return tc.second
			}, func(id int) error {
				changes = append(changes, id)
				st.Uid = uint32(id)
				st.Ctim.Sec++
				return nil
			})
		if got != tc.want || !slices.Equal(changes, tc.owners) {
			t.Errorf("%v got %v, %v", tc, got, changes)
		}
	}
}

func TestManagedOutputErrorClasses(t *testing.T) {
	for err, want := range map[error]string{
		unix.EACCES: "DENIED", unix.EPERM: "DENIED", unix.EDQUOT: "QUOTA",
		unix.ENOSPC: "SPACE", unix.EROFS: "READONLY", unix.EOPNOTSUPP: "UNSUPPORTED",
		unix.EIO: "IO", unix.ESTALE: "IO", unix.EINVAL: "UNVERIFIED",
	} {
		code := outputError(fmt.Errorf("sensitive details: %w", err))
		if code == denied || outputReason(code) != want {
			t.Error(want)
		}
	}
	const ro = "38 7 8:1 /project/Apps /apps ro,nosuid - ext4 /dev/device rw,relatime\n"
	if matchingMount(ro, "38", "Apps") || !localBind(ro, "38", "Apps", true) || localBind(ro, "38", "backups", true) {
		t.Fatal("readonly classification")
	}
}
