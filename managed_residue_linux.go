package main

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"
)

// A previous first start may have failed immediately before or after its
// chown. Only report a positively verified, empty, unmarked interruption.
// There is no recovery-by-name, adoption, rename, removal or permission fix.
const residueHasContent = 43

func emptyResidue(fd int) bool {
	flags, e := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	must(e)
	require(flags&unix.O_PATH != 0)
	r, e := unix.Openat(fd, ".", unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	must(e)
	f := os.NewFile(uintptr(r), "residue")
	defer f.Close()
	var st unix.Stat_t
	must(unix.Fstat(r, &st))
	require(st.Mode == unix.S_IFDIR|0700 && st.Uid == uint32(os.Geteuid()) && st.Gid == st.Uid)
	// No file is opened and not even its name is returned.
	entries, e := f.Readdirnames(1)
	require(e == nil || e == io.EOF)
	confirmAt(fd, ".", r, st)
	return len(entries) == 0 && e == io.EOF
}

func classifyResidue(f *os.File, uid uint32) bool {
	if uid == 0 {
		return emptyResidue(int(f.Fd()))
	}
	// An O_PATH descriptor confers no read permission. Re-open under
	// the owner, without DAC_OVERRIDE, before reporting emptiness.
	cmd := exec.Command("/layolink", "unprivileged-managed-residue")
	cmd.Env = []string{"GOMAXPROCS=2"}
	cmd.ExtraFiles = []*os.File{f}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1000, Gid: 1000}}
	err := cmd.Run()
	if err == nil {
		return true
	}
	var exit *exec.ExitError
	require(errors.As(err, &exit) && exit.ExitCode() == residueHasContent)
	return false
}

func rejectInterruptedEnrollment(roots [2]*outerDir) {
	if !roots[0].existing && !roots[1].existing {
		return
	}
	mounts := managedMounts()
	var files [2]*os.File
	var nodes [2]unix.Stat_t
	mask, empty := 0, 0
	for i, root := range roots {
		if !root.existing {
			continue
		}
		mask |= 1 << i
		storageCode = root.role + "_RESIDUE_REVIEW"
		parent := int(root.dir.Fd())
		fd, e := unix.Openat(parent, isolatedDir, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		must(e)
		files[i] = os.NewFile(uintptr(fd), "residue")
		defer files[i].Close()
		must(unix.Fstat(fd, &nodes[i]))
		st := nodes[i]
		require(st.Dev == root.state.Dev && st.Mode == unix.S_IFDIR|0700 && (st.Uid == 0 || st.Uid == 1000) && st.Gid == st.Uid)
		confirmAt(parent, isolatedDir, fd, st)
		if classifyResidue(files[i], st.Uid) {
			empty |= 1 << i
		}
	}
	now := managedMounts()
	storageCode = "NAS_RESIDUE_CHANGED"
	require(now == mounts)
	for i, root := range roots {
		root.verify()
		storageCode = "NAS_RESIDUE_CHANGED"
		parent := int(root.dir.Fd())
		confirmAt(unix.AT_FDCWD, storagePaths[i], parent, root.state)
		if root.existing {
			confirmAt(parent, isolatedDir, int(files[i].Fd()), nodes[i])
		}
	}
	switch {
	case mask != 0 && mask == empty:
		storageCode = [...]string{"", "NAS_EMPTY_A_ONLY", "NAS_EMPTY_B_ONLY", "NAS_EMPTY_BOTH"}[mask]
	case mask == 3 && empty == 0 && nodes[0].Uid == 1000 && nodes[1].Uid == 1000:
		storageCode = "NAS_EXPECT_EMPTY"
	default:
		storageCode = "PAIR_PARTIAL"
	}
	panic("existing storage")
}
