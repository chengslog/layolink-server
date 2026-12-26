// Standalone metadata-only diagnostic for the v1.3.21 entry gates.
// No imports from the server, no file-content reads outside procfs.
package main

import (
	"fmt"
	"io"
	"os"
	"path"
	"runtime/debug"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func stop(code string) {
	fmt.Println(code)
	os.Exit(2)
}
func require(ok bool, code string) {
	if !ok {
		stop(code)
	}
}
func proc(name string) string {
	b, e := os.ReadFile("/proc/" + name)
	require(e == nil, "P01_PROC_UNAVAILABLE")
	return string(b)
}
func status() map[string]string {
	m := map[string]string{}
	for line := range strings.SplitSeq(proc("thread-self/status"), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok {
			m[k] = strings.Join(strings.Fields(v), " ")
		}
	}
	return m
}

const zero = "0000000000000000"

func identity() {
	m := status()
	require(m["Uid"] == "0 0 0 0" && m["Gid"] == "0 0 0 0", "P02_START_ID")
	for _, n := range []string{"self/uid_map", "self/gid_map"} {
		require(strings.Join(strings.Fields(proc(n)), " ") == "0 0 4294967295", "P03_MAPPING")
	}
	require(m["NoNewPrivs"] == "1", "P04_NNP")
	const expected = "00000000000001c1"
	require(m["CapEff"] == expected && m["CapPrm"] == expected, "P05_CAP_SET")
	require(m["CapInh"] == zero, "P06_INHERIT")
	fmt.Println("P00_START_OK")
}
func drop(next string) {
	for _, bit := range []uintptr{unix.CAP_CHOWN, unix.CAP_SETUID, unix.CAP_SETGID, unix.CAP_SETPCAP} {
		_, _, e := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_CAPBSET_DROP, bit, 0, 0, 0, 0)
		require(e == 0, "D01_BOUNDING")
	}
	require(syscall.Setgroups(nil) == nil, "D02_GROUPS")
	require(syscall.Setresgid(1000, 1000, 1000) == nil, "D03_GID")
	require(syscall.Setresuid(1000, 1000, 1000) == nil, "D04_UID")
	_ = syscall.Exec("/check", []string{"/check", next}, []string{"GOTRACEBACK=none"})
	stop("D05_EXEC")
}
func verify() {
	m := status()
	require(m["Uid"] == "1000 1000 1000 1000" && m["Gid"] == "1000 1000 1000 1000", "D06_ID")
	groups, ok := m["Groups"]
	require(ok && groups == "" && m["NoNewPrivs"] == "1", "D07_GROUPS_NNP")
	for _, key := range []string{"CapInh", "CapEff", "CapPrm", "CapAmb", "CapBnd"} {
		require(m[key] == zero, "D08_RESIDUAL")
	}
	fmt.Println("D00_DROP_OK")
}

var roots = []string{"/data", "/private"}

func mounts(bound bool) {
	for i, line := range strings.Split(proc("net/dev"), "\n") {
		if i >= 2 && strings.TrimSpace(line) != "" {
			name, _, ok := strings.Cut(line, ":")
			require(ok && strings.TrimSpace(name) == "lo", "S01_NETWORK")
		}
	}
	parent := ""
	count := map[string]int{}
	for l := range strings.SplitSeq(proc("self/mountinfo"), "\n") {
		if l == "" {
			continue
		}
		a, b, ok := strings.Cut(l, " - ")
		f, g := strings.Fields(a), strings.Fields(b)
		require(ok && len(f) >= 6 && len(g) >= 3, "M01_TABLE")
		dst := f[4]
		switch dst {
		case "/":
			require(strings.HasPrefix(f[5]+",", "ro,"), "S02_ROOT_RW")
		case "/data", "/private":
			require(bound, "S03_EXTRA_MOUNT")
			require(strings.HasPrefix(f[5]+",", "ro,"), "M02_NOT_RO")
			require(path.Base(f[3]) == path.Base(dst), "M03_SOURCE")
			require(g[0] == "ext4" || g[0] == "btrfs" || g[0] == "xfs", "M04_FS")
			require(strings.HasPrefix(g[2]+",", "rw,"), "M05_SUPERBLOCK_RO")
			key := f[2] + ":" + path.Dir(f[3])
			require(parent == "" || parent == key, "M06_PARENT")
			parent = key
		case "/etc/resolv.conf", "/etc/hosts", "/etc/hostname":
		default:
			require(!strings.HasPrefix(dst, "/data/") && !strings.HasPrefix(dst, "/private/"), "M07_NESTED")
			require(dst == "/proc" || dst == "/sys" || dst == "/dev" || strings.HasPrefix(dst, "/proc/") || strings.HasPrefix(dst, "/sys/") || strings.HasPrefix(dst, "/dev/"), "S03_EXTRA_MOUNT")
		}
		count[dst]++
	}
	require(count["/"] == 1, "M01_TABLE")
	if bound {
		require(count["/data"] == 1 && count["/private"] == 1, "M08_PAIR_MOUNT")
	}
}

func classify(s unix.Stat_t) string {
	if s.Mode&unix.S_IFMT != unix.S_IFDIR {
		return "TYPE"
	}
	if s.Uid == 0 && s.Gid == 0 {
		if s.Mode == unix.S_IFDIR|0755 {
			return "NEW"
		}
		return "MODE"
	}
	if s.Uid == 1000 && s.Gid == 1000 {
		if s.Mode == unix.S_IFDIR|0700 {
			return "OWNED"
		}
		return "MODE"
	}
	return "OWNER"
}

// These are name classes only, not evidence of grants or authenticity.
func category(key string) string {
	switch key {
	case "system.posix_acl_access":
		return "POSIX_ACCESS"
	case "system.posix_acl_default":
		return "POSIX_DEFAULT"
	case "system.nfs4_acl", "system.nfs4acl", "system.richacl":
		return "NFS_RICH_ACL"
	case "security.NTACL", "user.NTACL":
		return "NT_ACL"
	case "user.DOSATTRIB":
		return "DOS_META"
	case "security.selinux":
		return "SELINUX"
	}
	ns, name, _ := strings.Cut(strings.ToLower(key), ".")
	prefix := "OTHER"
	switch ns {
	case "user", "security", "system", "trusted":
		prefix = strings.ToUpper(ns)
	}
	for _, stem := range []string{"ugreen", "ugos", "syno", "ugacl", "ug_acl", "ug.acl"} {
		if strings.HasPrefix(name, stem) && strings.Contains(name, "acl") {
			return prefix + "_VENDOR_ACL"
		}
	}
	if strings.Contains(name, "acl") {
		return prefix + "_ACL_OTHER"
	}
	return prefix + "_OTHER"
}
func names(fd int) string {
	b := make([]byte, 65536)
	n, e := unix.Flistxattr(fd, b)
	if e != nil {
		return "UNAVAILABLE"
	}
	if n == 0 {
		return "NONE"
	}
	seen := map[string]bool{}
	var list []string
	for k := range strings.SplitSeq(string(b[:n]), "\x00") {
		if k == "" {
			continue
		}
		c := category(k)
		if !seen[c] {
			seen[c] = true
			list = append(list, c)
		}
	}
	sort.Strings(list)
	return strings.Join(list, "+")
}

const child = ".layolink-store"

func inspect(parent int, name, role string, outer bool) {
	var st unix.Stat_t
	e := unix.Fstatat(parent, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if e != nil {
		if e == unix.ENOENT {
			fmt.Println(role, "ABSENT")
		} else {
			fmt.Println(role, "STAT_UNAVAILABLE")
		}
		return
	}
	kind := classify(st)
	if kind == "TYPE" {
		fmt.Println(role, "NOT_DIRECTORY")
		return
	}
	fd, err := unix.Openat(parent, name, unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NOATIME|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_RDONLY, 0)
	if err != nil {
		fmt.Println(role, kind, "OPEN_UNAVAILABLE")
		return
	}
	f := os.NewFile(uintptr(fd), "dir")
	defer f.Close()
	var now unix.Stat_t
	if unix.Fstat(fd, &now) != nil || st.Dev != now.Dev || st.Ino != now.Ino || st.Ctim != now.Ctim {
		fmt.Println(role, "CHANGED")
		return
	}
	entries, err := f.Readdirnames(2)
	layout := "NONEMPTY"
	if err != nil && err != io.EOF {
		layout = "ENUM_UNAVAILABLE"
	} else if len(entries) == 0 {
		layout = "EMPTY"
	} else if outer && len(entries) == 1 && entries[0] == child {
		layout = "CHILD_ONLY"
	}
	fmt.Println(role, kind, layout, names(fd))
}
func scan(root, role string, service bool) {
	parent, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		fmt.Println(role, "PARENT_UNAVAILABLE")
		return
	}
	defer unix.Close(parent)
	var st unix.Stat_t
	if unix.Fstat(parent, &st) != nil {
		fmt.Println(role, "PARENT_UNAVAILABLE")
		return
	}
	if service == (st.Uid == 1000) {
		inspect(parent, ".", role+"_OUT", true)
	}
	var cs unix.Stat_t
	err = unix.Fstatat(parent, child, &cs, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		if !service {
			if err == unix.ENOENT {
				fmt.Println(role+"_IN", "ABSENT")
			} else {
				fmt.Println(role+"_IN", "ROOT_STAT_UNAVAILABLE")
			}
		} else if err != unix.ENOENT {
			fmt.Println(role+"_IN", "SERVICE_STAT_UNAVAILABLE")
		}
		return
	}
	if service == (cs.Uid == 1000) {
		inspect(parent, child, role+"_IN", false)
	}
}
func main() {
	debug.SetTraceback("none")
	defer func() {
		if recover() != nil {
			stop("E99_UNKNOWN")
		}
	}()
	require(len(os.Args) == 2, "S00_MODE")
	switch mode := os.Args[1]; mode {
	case "identity", "pair":
		fmt.Println("R00_READ_ONLY WRITE_DB_KEYS_UNTESTED")
		identity()
		mounts(mode == "pair")
		if mode == "identity" {
			drop("identity-done")
		}
		fmt.Println("M00_READ_ONLY_OK")
		scan(roots[0], "A", false)
		scan(roots[1], "B", false)
		drop("pair-done")
	case "identity-done":
		verify()
		fmt.Println("R01_MOUNTS_UNTESTED")
	case "pair-done":
		verify()
		mounts(true)
		scan(roots[0], "A", true)
		scan(roots[1], "B", true)
		fmt.Println("R05_NAMES_ONLY VALUES_ACCESS_PAIR_UNTESTED")
	default:
		stop("S00_MODE")
	}
}
