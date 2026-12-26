package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// No environment-supplied paths, shell or access to the service's vault.
func directoryCommand(args []string) bool {
	if len(args) == 1 {
		switch args[0] {
		case "init-storage":
			storageInit()
			return true
		case "check-storage", "mark-storage":
			storageChild(args[0] == "mark-storage")
			return true
		}
	}
	if args[0] == "probe-directory" {
		os.Exit(probeDirectory())
	}
	if args[0] != "init-directories" {
		return false
	}
	if os.Geteuid() != 0 || os.Getegid() != 0 || !initPrivileges() || (len(args) != 2 && len(args) != 3) || args[1] != "Apps" || (len(args) == 3 && args[2] != "backups") {
		fmt.Println("目录初始化已跳过，请核对初始化身份、能力、用户映射与专用目录参数。")
		return true
	}
	for _, name := range args[1:] {
		fmt.Printf("%s · %s\n", name, prepareDirectory(name))
	}
	return true
}

const denied = 42

const directoryCaps = 1<<unix.CAP_CHOWN | 1<<unix.CAP_SETUID | 1<<unix.CAP_SETGID

func initPrivileges() bool { return exactPrivileges(directoryCaps) }

func exactPrivileges(allowed uint32) bool {
	for _, file := range []string{"/proc/self/uid_map", "/proc/self/gid_map"} {
		data, err := os.ReadFile(file)
		if err != nil || strings.Join(strings.Fields(string(data)), " ") != "0 0 4294967295" {
			return false
		}
	}
	var hdr unix.CapUserHeader
	hdr.Version = unix.LINUX_CAPABILITY_VERSION_3
	var caps [2]unix.CapUserData
	nnp, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	return err == nil && nnp == 1 && unix.Capget(&hdr, &caps[0]) == nil &&
		caps[0].Effective == allowed && caps[0].Permitted == allowed && caps[0].Inheritable == 0 && caps[1] == (unix.CapUserData{})
}

// Executed with only the pinned directory on fd 3, after dropping groups
// and changing all real/effective/saved IDs. Never create a named entry.
func probeDirectory() int {
	groups, err := os.Getgroups()
	if os.Getuid() != 1000 || os.Geteuid() != 1000 || os.Getgid() != 1000 || os.Getegid() != 1000 || err != nil || len(groups) != 0 {
		return 1
	}
	fd, err := unix.Openat(3, ".", unix.O_TMPFILE|unix.O_EXCL|unix.O_WRONLY|unix.O_CLOEXEC, 0600)
	if err == unix.EACCES {
		return denied
	}
	if err != nil || unix.Close(fd) != nil {
		return 1
	}
	return 0
}

func serviceProbe(dir *os.File) int {
	cmd := exec.Command("/layolink", "probe-directory")
	cmd.Env = []string{}
	cmd.ExtraFiles = []*os.File{dir}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1000, Gid: 1000}}
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == denied {
			return denied
		}
		return 1
	}
	return 0
}

// Cross-check the open file's mount ID, mount root basename and exact
// destination. Never accept an image directory, a subtree or a remote FS.
func mountID(fd int) string {
	info, err := os.ReadFile("/proc/self/fdinfo/" + strconv.Itoa(fd))
	if err != nil {
		return ""
	}
	var id string
	for line := range strings.SplitSeq(string(info), "\n") {
		if v, ok := strings.CutPrefix(line, "mnt_id:"); ok {
			id = strings.TrimSpace(v)
		}
	}
	return id
}

func dedicatedMount(fd int, name string) bool {
	id := mountID(fd)
	table, err := os.ReadFile("/proc/self/mountinfo")
	return err == nil && matchingMount(string(table), id, name)
}

func matchingMount(table, id, name string) bool {
	return localBind(table, id, name, false)
}

// Only the managed service's optional destinations may be read-only.
// The ownership path always calls matchingMount, which requires rw.
func localBind(table, id, name string, allowReadOnly bool) bool {
	modeOK := func(options string) bool {
		mode, _, _ := strings.Cut(options, ",")
		return mode == "rw" || allowReadOnly && mode == "ro"
	}
	for line := range strings.SplitSeq(table, "\n") {
		before, after, ok := strings.Cut(line, " - ")
		m, fs := strings.Fields(before), strings.Fields(after)
		if !ok || len(m) < 6 || len(fs) < 3 || m[0] != id {
			continue
		}
		return m[4] == "/"+strings.ToLower(name) && path.Base(m[3]) == name &&
			modeOK(m[5]) && modeOK(fs[2]) &&
			(fs[0] == "ext4" || fs[0] == "btrfs" || fs[0] == "xfs")
	}
	return false
}

func inspectDirectory(dir *os.File, name string, uid uint32) (unix.Stat_t, bool) {
	fd := int(dir.Fd())
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uid || st.Gid != 0 || st.Mode != unix.S_IFDIR|0755 || !dedicatedMount(fd, name) {
		return st, false
	}
	if n, err := unix.Flistxattr(fd, nil); err != nil || n != 0 {
		return st, false
	}
	if _, err := dir.Seek(0, io.SeekStart); err != nil {
		return st, false
	}
	_, err := dir.Readdirnames(1)
	var now unix.Stat_t
	return st, err == io.EOF && unix.Fstat(fd, &now) == nil && now.Ctim == st.Ctim
}

func prepareDirectory(name string) string {
	fd, err := unix.Open("/"+strings.ToLower(name), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "无法安全打开目录，请核对挂载与权限"
	}
	dir := os.NewFile(uintptr(fd), name)
	defer dir.Close()
	if !dedicatedMount(fd, name) || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return "未确认独立可写的本地专用挂载或目录正忙，已跳过"
	}
	return initializeOwner(func(uid uint32) (unix.Stat_t, bool) {
		return inspectDirectory(dir, name, uid)
	}, func() int { return serviceProbe(dir) }, func(uid int) error {
		return unix.Fchown(fd, uid, -1)
	})
}

type ownerOutcome uint8

const (
	keptOwner ownerOutcome = iota
	writableOwner
	unverifiedOwner
	changedOwner
	failedOwner
	updatedOwner
	restoredOwner
	reviewOwner
)

func initializeOwner(inspect func(uint32) (unix.Stat_t, bool), probe func() int, owner func(int) error) string {
	return [...]string{
		keptOwner:       "保留原目录（非空、属性不匹配或无法确认），如不可写请核对 UID 1000 权限",
		writableOwner:   "UID 1000 已可写",
		unverifiedOwner: "无法确认 UID 1000 创建被拒，请检查文件系统、空间与初始化权限",
		changedOwner:    "目录状态已变，已跳过",
		failedOwner:     "无法调整属主，请核对 CHOWN 与 NAS 授权",
		updatedOwner:    "已仅调整目录属主，UID 1000 可创建文件",
		restoredOwner:   "复测失败，已恢复原属主，请检查 NAS 授权",
		reviewOwner:     "复测失败，目录已变化或无法安全回滚，请检查属主与权限",
	}[initializeOwnerChecked(inspect, probe, owner)]
}

// Shared decision for the explicit initializer and the opt-in single
// service. Only an actual create denial can trigger an ownership change.
// If another writer appears after chown, never try to take back its files.
func initializeOwnerChecked(inspect func(uint32) (unix.Stat_t, bool), probe func() int, owner func(int) error) ownerOutcome {
	before, ok := inspect(0)
	if !ok {
		return keptOwner
	}
	switch probe() {
	case 0:
		return writableOwner
	case denied:
	default:
		return unverifiedOwner
	}
	if now, ok := inspect(0); !ok || phaseStat(now) != phaseStat(before) {
		return changedOwner
	}
	if owner(1000) != nil {
		return failedOwner
	}
	after, ok := inspect(1000)
	if !ok || before.Dev != after.Dev || before.Ino != after.Ino {
		return reviewOwner
	}
	ok = probe() == 0
	if now, valid := inspect(1000); !valid || phaseStat(now) != phaseStat(after) {
		return reviewOwner
	}
	if ok {
		return updatedOwner
	}
	if owner(0) == nil {
		return restoredOwner
	}
	return reviewOwner
}
