package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func phaseStat(s unix.Stat_t) phaseNode {
	return phaseNode{uint64(s.Dev), s.Ino, int64(s.Ctim.Sec), int64(s.Ctim.Nsec)}
}

func openPhaseDirectory(p string) *os.File {
	fd, e := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	must(e)
	return os.NewFile(uintptr(fd), p)
}

// Compare both sides of each lookup. Never use ownership/mode alone as proof
// that the current name still designates the file that was inspected.
func confirmAt(parent int, name string, fd int, expected unix.Stat_t) {
	var current, linked unix.Stat_t
	must(unix.Fstat(fd, &current))
	must(unix.Fstatat(parent, name, &linked, unix.AT_SYMLINK_NOFOLLOW))
	for _, s := range []unix.Stat_t{current, linked} {
		require(phaseStat(s) == phaseStat(expected) && s.Mode == expected.Mode && s.Uid == expected.Uid &&
			s.Gid == expected.Gid && s.Nlink == expected.Nlink && s.Size == expected.Size)
	}
}

func inspectManaged() phaseView {
	v := phaseView{Mounts: managedMounts()}
	for i, p := range storagePaths {
		role := []string{"A", "B"}[i]
		storageCode = role + "_TRAVERSE"
		dir := openPhaseDirectory(p)
		defer dir.Close()
		fd := int(dir.Fd())
		require(dedicatedMount(fd, path.Base(p)))
		d := outerDir{dir: dir, role: role}
		d.inspect()
		side := phaseSide{Root: phaseStat(d.state), Policy: d.policy}
		storageCode = role + "_CHILD"
		var s unix.Stat_t
		err := unix.Fstatat(fd, isolatedDir, &s, unix.AT_SYMLINK_NOFOLLOW)
		if d.existing {
			must(err)
			require(s.Dev == d.state.Dev && s.Uid == 1000 && s.Gid == 1000 && s.Mode == unix.S_IFDIR|0700)
			side.Child = phaseStat(s)
		} else {
			require(err == unix.ENOENT)
		}
		d.verify()
		confirmAt(unix.AT_FDCWD, p, fd, d.state)
		v.Sides[i] = side
	}
	return v
}

// One anonymous pipe contains only a fixed-length change detector. No paths,
// authority-bearing directory handles, raw xattrs, identities or application
// data cross the credential boundary. Never put the receipt in argv or logs.
func phasePipe(seal phaseReceipt) *os.File {
	r, w, e := os.Pipe()
	must(e)
	defer w.Close()
	n, e := w.Write(seal[:])
	must(e)
	require(n == len(seal))
	return r
}

func receivePhase(fd int) phaseReceipt {
	storageCode = "NAS_HANDOFF"
	require(fd >= 3)
	var s unix.Stat_t
	must(unix.Fstat(fd, &s))
	require(s.Mode&unix.S_IFMT == unix.S_IFIFO && s.Uid == 0)
	link, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
	must(err)
	require(strings.HasPrefix(link, "pipe:["))
	defer unix.Close(fd)
	must(unix.SetNonblock(fd, true))
	var raw [len(phaseReceipt{}) + 1]byte
	n, e := unix.Read(fd, raw[:])
	must(e)
	require(n == len(phaseReceipt{}))
	return phaseReceipt(raw[:n])
}

// One short-lived read-only execution of this same image. The parent's
// retained startup capabilities are intentionally unavailable here. Unlike
// an access(2) prediction this executes the exact checks as the service.
func previewManaged(seal phaseReceipt) {
	storageCode = "NAS_SERVICE_PRECHECK"
	reader := phasePipe(seal)
	defer reader.Close()
	cmd := exec.Command("/layolink", "unprivileged-managed-preview", "3")
	cmd.Env = []string{"GOMAXPROCS=2"}
	cmd.ExtraFiles = []*os.File{reader}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1000, Gid: 1000}}
	if _, err := cmd.Output(); err != nil {
		// Only known, fixed diagnostic categories may leave the child.
		if exit, ok := err.(*exec.ExitError); ok {
			line, _, _ := bytes.Cut(exit.Stderr, []byte{'\n'})
			storageCode = phasePreviewStop(string(line))
		}
		panic("service precheck failed")
	}
}

// Only opt-in enrollment takes the two existing locks and has any mkdir
// action on the protected pair. Only a service start can prepare the
// independent optional mounts. A probe never invokes that code.
func prepareManaged(mode phaseMode) *os.File {
	var roots [2]*outerDir
	if mode == phaseNew {
		for i, p := range storagePaths {
			role := []string{"A", "B"}[i]
			storageCode = role + "_BUSY"
			dir := openPhaseDirectory(p)
			defer dir.Close()
			fd := int(dir.Fd())
			require(dedicatedMount(fd, path.Base(p)))
			must(unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB))
			roots[i] = &outerDir{dir: dir, role: role}
			roots[i].inspect()
		}
		rejectInterruptedEnrollment(roots)
	}
	seal := phasePrepare(mode, inspectManaged, previewManaged, func(i int) (phaseNode, phaseReceipt) {
		// Both handles were locked before the fresh path-based inspection.
		// A change on B in that interval must not leave an avoidable A.
		// Once A is created its old ctime is consumed by afterCreate.
		for j := i; j < len(roots); j++ {
			d := roots[j]
			d.verify()
			confirmAt(unix.AT_FDCWD, storagePaths[j], int(d.dir.Fd()), d.state)
		}
		return roots[i].create()
	})
	if mode == phaseNew || mode == phaseReopen {
		prepareManagedOutputs(mode, seal)
	}
	return phasePipe(seal)
}

var bootstrapInventory phaseInventory
var serviceView phaseView
var serviceMode phaseMode
var innerPolicy [2]phaseReceipt
var innerChecked [2]bool

func acceptManaged(mode phaseMode, fd int) {
	serviceMode = mode
	serviceView = phaseAccept(mode, receivePhase(fd), inspectManaged, func(candidate phaseView) [2]phaseReceipt {
		serviceView = candidate
		verifyManagedPair()
		return innerPolicy
	})
	if mode == phasePreview {
		serviceView.match(inspectManaged())
		os.Exit(0)
	}
	storageSub = isolatedDir
	verifyManagedPair()
}

func verifyManagedPair() {
	phaseReadBoth(serviceMode, serviceView, inspectManaged, verifyOuter)
}

func openManagedChild(i int) *os.File {
	storageCode = []string{"A_CHILD", "B_CHILD"}[i]
	dir := openPhaseDirectory(storagePaths[i])
	defer dir.Close()
	parent := int(dir.Fd())
	var s unix.Stat_t
	must(unix.Fstat(parent, &s))
	require(phaseStat(s) == serviceView.Sides[i].Root)
	fd, e := unix.Openat(parent, isolatedDir, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	must(e)
	must(unix.Fstat(fd, &s))
	require(phaseStat(s) == serviceView.Sides[i].Child && s.Uid == 1000 && s.Gid == 1000 && s.Mode == unix.S_IFDIR|0700)
	confirmAt(parent, isolatedDir, fd, s)
	return os.NewFile(uintptr(fd), "storage")
}

// The managed probe only needs the public LAN certificate. Walk from a pinned
// parent with no-follow opens, validate its metadata, then check again. Never
// follow a substituted intermediate directory or read any vault secret.
func managedCertificate() []byte {
	// The public certificate by itself says nothing about the data-side
	// marker. Validate both paired directory names without opening the DB,
	// private key or any vault record. This is not a full startup audit.
	var marker string
	for i, p := range workRoots() {
		storageCode = []string{"A_TAG", "B_TAG"}[i]
		entries, e := storageEntries(p)
		must(e)
		tag := storageTag(entries)
		storageCode = "PAIR_INCOMPLETE"
		require(strings.HasPrefix(tag, pairedPrefix))
		storageCode = "PAIR_MISMATCH"
		require(marker == "" || marker == tag)
		marker = tag
		name := path.Join(p, tag)
		secureNode(name, true)
		items, e := storageEntries(name)
		must(e)
		require(len(items) == 0)
	}
	storageCode = "PAIR_LIVE"
	_, ok := currentPair(marker)
	require(ok)
	storageCode = "NAS_PROBE_CERT"
	dir := openManagedChild(1)
	defer dir.Close()
	storageCode = "NAS_PROBE_CERT"
	parent := int(dir.Fd())
	vault, e := unix.Openat(parent, "layolink", unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	must(e)
	defer unix.Close(vault)
	var d, f unix.Stat_t
	must(unix.Fstat(vault, &d))
	require(d.Uid == 1000 && d.Gid == 1000 && d.Mode == unix.S_IFDIR|0700)
	checkACL(vault, true, false, "PROBE_DIR")
	storageCode = "NAS_PROBE_CERT"
	must(unix.Fstatat(vault, "console.crt", &f, unix.AT_SYMLINK_NOFOLLOW))
	require(f.Uid == 1000 && f.Gid == 1000 && f.Mode == unix.S_IFREG|0600 && f.Nlink == 1 && f.Size > 0 && f.Size <= 1<<20)
	fd, e := unix.Openat(vault, "console.crt", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	must(e)
	defer unix.Close(fd)
	confirmAt(parent, "layolink", vault, d)
	confirmAt(vault, "console.crt", fd, f)
	checkACL(fd, false, false, "PROBE_FILE")
	storageCode = "NAS_PROBE_CERT"
	buf := make([]byte, f.Size)
	n, e := unix.Read(fd, buf)
	must(e)
	require(n == len(buf))
	confirmAt(vault, "console.crt", fd, f)
	confirmAt(parent, "layolink", vault, d)
	verifyManagedPair()
	return buf
}

// Use openat relative to a verified child. Reject link components at all
// levels, including the vault directory, when walking the startup tree.
func managedOpen(p string, dir bool) *os.File {
	for i, root := range workRoots() {
		if p == root {
			require(dir)
			return openManagedChild(i)
		}
		rel, ok := strings.CutPrefix(p, root+"/")
		if !ok {
			continue
		}
		parent := openManagedChild(i)
		parts := strings.Split(rel, "/")
		for j, name := range parts {
			require(name != "" && name != "." && name != "..")
			flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
			if dir || j < len(parts)-1 {
				flags |= unix.O_DIRECTORY
			}
			fd, e := unix.Openat(int(parent.Fd()), name, flags, 0)
			parent.Close()
			must(e)
			parent = os.NewFile(uintptr(fd), p)
		}
		return parent
	}
	panic("outside storage")
}

func storageEntries(p string) ([]os.DirEntry, error) {
	if !managedStorage {
		return os.ReadDir(p)
	}
	prev := storageCode
	dir := managedOpen(p, true)
	defer dir.Close()
	storageCode = prev
	return dir.ReadDir(-1)
}

func managedChildAction(i int, action func(*os.File)) {
	verifyManagedPair()
	dir := openManagedChild(i)
	defer dir.Close()
	action(dir)
	serviceView = serviceView.afterChildWrite(i, inspectManaged())
	verifyManagedPair()
}

func managedAnonymousChecks() {
	for i := range storagePaths {
		managedChildAction(i, func(dir *os.File) {
			role := []string{"A", "B"}[i]
			storageCode = role + "_WRITE_PROBE"
			probe, e := unix.Openat(int(dir.Fd()), ".", unix.O_TMPFILE|unix.O_EXCL|unix.O_RDWR|unix.O_CLOEXEC, 0600)
			must(e)
			defer unix.Close(probe)
			var s unix.Stat_t
			must(unix.Fstat(probe, &s))
			require(s.Uid == 1000 && s.Gid == 1000 && s.Mode == unix.S_IFREG|0600 && s.Nlink == 0)
			checkACL(probe, false, false, role+"_ANON")
			storageCode = role + "_WRITE_PROBE"
			must(unix.Flock(probe, unix.LOCK_EX|unix.LOCK_NB))
			n, err := unix.Pwrite(probe, []byte{42}, 0)
			must(err)
			require(n == 1)
			must(unix.Fsync(probe))
			var check [2]byte
			n, err = unix.Pread(probe, check[:], 0)
			must(err)
			require(n == 1 && check[0] == 42)
			must(dir.Sync())
		})
	}
}

func manageVaultDirectory(blank bool) {
	verifyManagedPair()
	if blank {
		managedChildAction(1, func(dir *os.File) {
			storageCode = "NAS_NEW_VAULT"
			must(unix.Mkdirat(int(dir.Fd()), "layolink", 0700))
			must(dir.Sync())
		})
	} else {
		require(!checkStorage(false))
	}
	storageCode = "PAIR_VAULT"
	secureNode(path.Join(workRoots()[1], "layolink"), true)
}

// On reopen do not try even an anonymous file until the original vault,
// database and binding were independently validated. A missing file or
// interrupted enrollment is never turned into a new installation.
func beforeManagedDB(blank bool) {
	if blank {
		// bindChecked created the new data-side binding.
		serviceView = serviceView.afterChildWrite(0, inspectManaged())
		verifyManagedPair()
	} else {
		require(!checkStorage(false))
		managedAnonymousChecks()
		require(!checkStorage(false))
		bootstrapInventory = phaseInventory{}
	}
	storageCode = "PAIR_DB"
}

// Limit early vault/binding reads to the object recorded in the read-only
// inventory. The inventory is discarded before the server starts. This is
// not a general filesystem sandbox or a substitute for a trusted host.
func bootstrapRead(p string) ([]byte, error) {
	if bootstrapInventory.previous == nil {
		return os.ReadFile(p)
	}
	saved := storageCode
	storageCode = "NAS_FILE_CHANGED"
	known, ok := bootstrapInventory.previous[p]
	require(ok)
	f := managedOpen(p, false)
	defer f.Close()
	fd := int(f.Fd())
	storageCode = "NAS_FILE_CHANGED"
	var st unix.Stat_t
	must(unix.Fstat(fd, &st))
	require(st.Uid == 1000 && st.Gid == 1000 && st.Mode == unix.S_IFREG|0600 && st.Nlink == 1 && st.Size > 0)
	_, _, policy := readACL(fd, false, false, "NODE")
	storageCode = "NAS_FILE_CHANGED"
	require(known == (phaseObject{Node: phaseStat(st), Size: st.Size, Policy: policy}))
	confirmAt(unix.AT_FDCWD, p, fd, st)
	b, e := io.ReadAll(f)
	must(e)
	require(int64(len(b)) == st.Size)
	confirmAt(unix.AT_FDCWD, p, fd, st)
	storageCode = saved
	return b, nil
}
