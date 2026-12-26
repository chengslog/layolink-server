package main

import (
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// The two optional outputs are never a reason to relax the core checks.
// A health probe and strict entry points do not call this function.
func prepareManagedOutputs(mode phaseMode, seal phaseReceipt) {
	require(managedStorage && (mode == phaseNew || mode == phaseReopen))
	mounts := managedMounts()
	// A short-lived execution under the final credentials validates the
	// protected pair before we adjust any optional directory. It has no
	// network code, bootstrap capabilities, file contents or keys to return.
	ready := sync.OnceValue(func() bool {
		kind := "unprivileged-managed-check-existing"
		if mode == phaseNew {
			kind = "unprivileged-managed-check-new"
		}
		reader := phasePipe(seal)
		defer reader.Close()
		return outputChild(kind, reader) == 0
	})
	for _, name := range []string{"Apps", "backups"} {
		if result := prepareManagedOutput(name, mounts, ready); result != "" {
			fmt.Fprintln(os.Stderr, "AUX", strings.ToUpper(name), result)
		}
	}
}

func outputChild(kind string, file *os.File) int {
	cmd := exec.Command("/layolink", kind)
	cmd.Env = []string{"GOMAXPROCS=2"}
	cmd.ExtraFiles = []*os.File{file}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1000, Gid: 1000}}
	if e := cmd.Run(); e != nil {
		var exit *exec.ExitError
		if errors.As(e, &exit) {
			return exit.ExitCode()
		}
		return 1
	}
	return 0
}

// No marker is consumed, no writable database connection is opened, and
// there is no initialization fallback. Normal startup still independently
// verifies the live database (including the WAL) after the permanent drop.
func verifyOutputPair(fd int) {
	mode := phaseReopen
	if managedEnrollment {
		mode = phaseNew
	}
	acceptManaged(mode, fd)
	roots := workRoots()
	if mode == phaseNew {
		for _, p := range roots {
			entries, e := storageEntries(p)
			must(e)
			require(len(entries) == 0)
		}
	} else {
		require(!checkStorage(false))
		entries, e := storageEntries(roots[0])
		must(e)
		tag := storageTag(entries)
		v := openVault(path.Join(roots[1], "layolink"), storeReopening)
		link := v.bindChecked(roots[0], false, true)
		// Check only a sealed pairing token in the main DB. If it has not
		// been checkpointed yet we must leave the optional outputs alone.
		db, e := sql.Open("sqlite", "file:"+path.Join(roots[0], "sync.db")+"?mode=ro&immutable=1&_pragma=trusted_schema(OFF)")
		must(e)
		defer db.Close()
		var binding string
		must(db.QueryRow("SELECT binding FROM layolink_storage WHERE singleton=1").Scan(&binding))
		require(same(binding, hash("layolink-managed-v1:"+link.ID+":"+tag)))
	}
	verifyManagedPair()
}

// Never change the owner of a directory bearing an explicit access ACL,
// including a restrictive one. Ownership is part of its meaning. Listed
// default ACLs, archive fields and opaque user metadata are left untouched.
// Only the direct self view can be queried, never any inheritance value.
func outputPolicy(fd int) (eligible bool) {
	saved := storageCode
	defer func() {
		storageCode = saved
		if recover() != nil {
			eligible = false
		}
	}()
	names := make([]byte, 65536)
	n, e := unix.Flistxattr(fd, names)
	must(e)
	keys := strings.Split(strings.TrimSuffix(string(names[:n]), "\x00"), "\x00")
	for _, key := range keys {
		if key == accessACL || key == ugSelf {
			return false
		}
	}
	c := aclInspection{&storageCode}
	c.readManagedMetadata(keys, true, "OUTPUT", func(key string, b []byte) (int, error) {
		require(key == ugSelf)
		count, err := c.storageAttribute(fd, key, b)
		require(count <= 0)
		return count, err
	})
	return true
}

const (
	outputDenied = 50 + iota
	outputReadOnly
	outputFull
	outputQuota
	outputUnsupported
	outputIO
	outputPolicyBlocked
	outputOther
)

func outputError(err error) int {
	switch {
	case errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM):
		return outputDenied
	case errors.Is(err, unix.EROFS):
		return outputReadOnly
	case errors.Is(err, unix.ENOSPC):
		return outputFull
	case errors.Is(err, unix.EDQUOT):
		return outputQuota
	case errors.Is(err, unix.EOPNOTSUPP), errors.Is(err, unix.ENOSYS), errors.Is(err, unix.EISDIR):
		return outputUnsupported
	case errors.Is(err, unix.EIO), errors.Is(err, unix.ESTALE):
		return outputIO
	}
	return outputOther
}

func outputReason(code int) string {
	switch code {
	case denied, outputDenied:
		return "DENIED"
	case outputReadOnly:
		return "READONLY"
	case outputFull:
		return "SPACE"
	case outputQuota:
		return "QUOTA"
	case outputUnsupported:
		return "UNSUPPORTED"
	case outputIO:
		return "IO"
	case outputPolicyBlocked:
		return "ACL_REVIEW"
	}
	return "UNVERIFIED"
}

// FD 3 is O_PATH. Reopen under the verified service identity. No named
// entry is created, even if the probe fails after the first write.
func probeManagedOutput(parent int) int {
	flags, e := unix.FcntlInt(uintptr(parent), unix.F_GETFL, 0)
	must(e)
	require(flags&unix.O_PATH != 0)
	dir, e := unix.Openat(parent, ".", unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return outputError(e)
	}
	defer unix.Close(dir)
	if !outputPolicy(dir) {
		return outputPolicyBlocked
	}
	fd, e := unix.Openat(dir, ".", unix.O_TMPFILE|unix.O_EXCL|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	// No other error, including EPERM or a denial at a later step, is
	// evidence of a missing owner permission.
	if e == unix.EACCES {
		return denied
	}
	if e != nil {
		return outputError(e)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	must(unix.Fstat(fd, &st))
	require(st.Mode == unix.S_IFREG|0600 && st.Uid == 1000 && st.Gid == 1000 && st.Nlink == 0)
	if e = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); e != nil {
		return outputError(e)
	}
	n, e := unix.Pwrite(fd, []byte{42}, 0)
	if e != nil {
		return outputError(e)
	}
	require(n == 1)
	if e = unix.Fsync(fd); e != nil {
		return outputError(e)
	}
	var b [2]byte
	n, e = unix.Pread(fd, b[:], 0)
	if e != nil {
		return outputError(e)
	}
	require(n == 1 && b[0] == 42)
	if e = unix.Fsync(dir); e != nil {
		return outputError(e)
	}
	return 0
}

func prepareManagedOutput(name string, mounts phaseReceipt, ready func() bool) (result string) {
	saved := storageCode
	defer func() {
		storageCode = saved
		if recover() != nil {
			result = "REVIEW"
		}
	}()
	require(name == "Apps" || name == "backups")
	target := "/" + strings.ToLower(name)
	// O_PATH lets us leave a private service-owned directory (e.g. 0700)
	// alone even when the bootstrap identity cannot list it.
	probeFD, e := unix.Open(target, unix.O_DIRECTORY|unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return outputReason(outputError(e))
	}
	pinnedPath := os.NewFile(uintptr(probeFD), "output")
	defer pinnedPath.Close()
	var fs unix.Statfs_t
	must(unix.Fstatfs(probeFD, &fs))
	if fs.Flags&unix.ST_RDONLY != 0 {
		return "READONLY"
	}
	var pinned unix.Stat_t
	must(unix.Fstat(probeFD, &pinned))
	if pinned.Uid == 1000 {
		return ""
	}
	if pinned.Uid != 0 || pinned.Gid != 0 || pinned.Mode != unix.S_IFDIR|0755 {
		return "OWNER_KEPT"
	}
	fd, e := unix.Openat(probeFD, ".", unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return outputReason(outputError(e))
	}
	dir := os.NewFile(uintptr(fd), "output")
	defer dir.Close()
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return "BUSY"
	}
	confirmAt(unix.AT_FDCWD, target, fd, pinned)
	var last unix.Stat_t
	reason := "REVIEW"
	inspect := func(uid uint32) (unix.Stat_t, bool) {
		var s unix.Stat_t
		must(unix.Fstat(fd, &s))
		require(s.Dev == pinned.Dev && s.Ino == pinned.Ino && s.Mode == pinned.Mode && s.Uid == uid && s.Gid == 0)
		require(managedMounts() == mounts && dedicatedMount(fd, name))
		if _, err := dir.Seek(0, io.SeekStart); err != nil {
			return s, false
		}
		if entries, err := dir.Readdirnames(1); len(entries) != 0 || err != io.EOF {
			if len(entries) != 0 {
				reason = "NONEMPTY_KEPT"
			}
			return s, false
		}
		if !outputPolicy(fd) {
			reason = "ACL_REVIEW"
			return s, false
		}
		confirmAt(unix.AT_FDCWD, target, probeFD, s)
		confirmAt(unix.AT_FDCWD, target, fd, s)
		last = s
		return s, true
	}
	probe := func() int {
		if !ready() {
			reason = "PAIR_REVIEW"
			return 1
		}
		code := outputChild("unprivileged-managed-output", pinnedPath)
		reason = outputReason(code)
		return code
	}
	owner := func(uid int) error {
		require(managedMounts() == mounts && dedicatedMount(fd, name))
		confirmAt(unix.AT_FDCWD, target, fd, last)
		// Never chmod, change the group, traverse contents, or use a path
		// for chown. The lock and same-inode checks apply on rollback too.
		err := unix.Fchown(fd, uid, -1)
		if err != nil {
			reason = outputReason(outputError(err))
		}
		return err
	}
	switch initializeOwnerChecked(inspect, probe, owner) {
	case writableOwner:
		return ""
	case updatedOwner:
		return "OWNER_READY"
	case changedOwner:
		return "CHANGED"
	case restoredOwner:
		return "RESTORED_" + reason
	case reviewOwner:
		return "REVIEW"
	}
	return reason
}
