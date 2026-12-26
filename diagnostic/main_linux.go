// Standalone metadata-only diagnostic for the v1.3.20 entry gates.
// No imports from the server, no file-content reads outside procfs.
package main

import (
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"runtime/debug"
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
func rootType(p, role string) string {
	var s unix.Stat_t
	require(unix.Lstat(p, &s) == nil, role+"_STAT")
	kind := classify(s)
	require(kind == "NEW" || kind == "OWNED", role+"_"+kind)
	return kind
}
func attrs(fd int, role string) {
	// List attribute names only. Never request values or print names.
	b := make([]byte, 65536)
	n, e := unix.Flistxattr(fd, b)
	require(e == nil, role+"_XATTR_UNKNOWN")
	if n == 0 {
		return
	}
	for key := range strings.SplitSeq(string(b[:n]), "\x00") {
		if strings.Contains(strings.ToLower(key), "acl") {
			stop(role + "_ACL")
		}
	}
	stop(role + "_XATTR")
}

var tagPattern = regexp.MustCompile("^\\.layolink-(new|empty)-[0-9a-f]{32}$")

func scan(p, role string, fresh bool) string {
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC | unix.O_NOATIME
	fd, e := unix.Open(p, flags, 0)
	require(e == nil, role+"_OPEN")
	f := os.NewFile(uintptr(fd), "dir")
	defer f.Close()
	attrs(fd, role)
	if fresh {
		_, e := f.Readdirnames(1)
		require(e == io.EOF, role+"_NOT_EMPTY_OR_UNREADABLE")
		return ""
	}
	tag := ""
	total := 0
	for {
		names, e := f.Readdirnames(32)
		for _, name := range names {
			total++
			require(total <= 4096, role+"_SCAN_LIMIT")
			if !strings.HasPrefix(name, ".layolink-empty-") && !strings.HasPrefix(name, ".layolink-new-") {
				continue
			}
			require(tag == "" && tagPattern.MatchString(name), role+"_TAG_FORMAT")
			t, err := unix.Openat(fd, name, flags, 0)
			require(err == nil, role+"_TAG_TYPE")
			var st unix.Stat_t
			require(unix.Fstat(t, &st) == nil && classify(st) == "OWNED", role+"_TAG_MODE")
			attrs(t, role)
			_ = unix.Close(t)
			tag = name
		}
		if e == io.EOF {
			break
		}
		require(e == nil, role+"_ENUM")
	}
	require(tag != "", role+"_NO_TAG")
	require(!strings.HasPrefix(tag, ".layolink-empty-") || total == 1, role+"_INCOMPLETE")
	return tag
}
func main() {
	debug.SetTraceback("none")
	defer func() {
		if recover() != nil {
			stop("E99_UNKNOWN")
		}
	}()
	require(len(os.Args) == 2, "S00_MODE")
	mode := os.Args[1]
	switch mode {
	case "identity", "pair":
		fmt.Println("R00_READ_ONLY WRITE_DB_KEYS_UNTESTED")
		identity()
		mounts(mode == "pair")
		if mode == "identity" {
			drop("identity-done")
		}
		fmt.Println("M00_READ_ONLY_OK")
		a, b := rootType(roots[0], "A"), rootType(roots[1], "B")
		require(a == b, "M09_PARTIAL")
		if a == "NEW" {
			scan(roots[0], "A", true)
			scan(roots[1], "B", true)
			drop("empty-done")
		}
		drop("owned-done")
	case "identity-done", "empty-done", "owned-done":
		verify()
		switch mode {
		case "identity-done":
			fmt.Println("R01_MOUNTS_UNTESTED")
		case "empty-done":
			fmt.Println("R02_EMPTY_TAGS_NA")
		case "owned-done":
			mounts(true)
			a, b := scan(roots[0], "A", false), scan(roots[1], "B", false)
			require(a == b, "M10_TAG_MISMATCH")
			if strings.HasPrefix(a, ".layolink-empty-") {
				fmt.Println("R03_STAGED")
			} else {
				fmt.Println("R04_TAG_MATCH")
			}
		}
	default:
		stop("S00_MODE")
	}
}
