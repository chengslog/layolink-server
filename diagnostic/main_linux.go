// Standalone metadata-only diagnostic for the v1.3.21 entry gates.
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

const child = ".layolink-store"

type result struct {
	shape    string
	tag      string
	severity int
}

func statSame(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Ctim == b.Ctim && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid
}

func openChecked(parent int, name string, owner bool) (*os.File, unix.Stat_t, string) {
	var before, now unix.Stat_t
	if e := unix.Fstatat(parent, name, &before, unix.AT_SYMLINK_NOFOLLOW); e != nil {
		return nil, now, "STAT_UNAVAILABLE"
	}
	if before.Mode&unix.S_IFMT != unix.S_IFDIR {
		return nil, now, "NOT_DIRECTORY"
	}
	flags := unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_RDONLY
	if owner {
		flags |= unix.O_NOATIME
	}
	fd, e := unix.Openat(parent, name, flags, 0)
	if e != nil {
		return nil, now, "OPEN_FAILED"
	}
	f := os.NewFile(uintptr(fd), "directory")
	if unix.Fstat(fd, &now) != nil || !statSame(before, now) {
		f.Close()
		return nil, now, "CHANGED"
	}
	return f, now, ""
}
func unchanged(f *os.File, st unix.Stat_t) bool {
	var after unix.Stat_t
	return unix.Fstat(int(f.Fd()), &after) == nil && statSame(st, after)
}

func meta(f *os.File, role string, outer, views bool) int {
	summary, sev := attrSummary(int(f.Fd()), outer)
	fmt.Println(role, summary)
	if views {
		sev = max(sev, queryViews(int(f.Fd()), role))
	}
	return sev
}

func beforeDrop(root, role string) result {
	var st unix.Stat_t
	bad := result{shape: "INVALID", severity: blocked}
	if unix.Fstatat(unix.AT_FDCWD, root, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
		fmt.Println(role, "STAT_UNAVAILABLE")
		return bad
	}
	kind := classify(st)
	if kind == "OWNED" {
		fmt.Println(role, "FLAT_DEFERRED")
		return result{shape: "FLAT"}
	}
	if kind != "NEW" {
		fmt.Println(role, "ROOT_"+kind)
		return bad
	}
	f, now, why := openChecked(unix.AT_FDCWD, root, true)
	if why != "" {
		fmt.Println(role, why)
		return bad
	}
	defer f.Close()
	if !statSame(st, now) {
		fmt.Println(role, "CHANGED")
		return bad
	}
	sev := meta(f, role+"_PRE", true, false)
	entries, e := f.Readdirnames(2)
	if (e != nil && e != io.EOF) || !unchanged(f, st) {
		fmt.Println(role, "ENUM_OR_CHANGE")
		return bad
	}
	switch {
	case len(entries) == 0:
		fmt.Println(role, "NEW_EMPTY")
		return result{shape: "EMPTY", severity: sev}
	case len(entries) == 1 && entries[0] == child:
		var c unix.Stat_t
		if unix.Fstatat(int(f.Fd()), child, &c, unix.AT_SYMLINK_NOFOLLOW) != nil || classify(c) != "OWNED" {
			fmt.Println(role, "CHILD_UNSAFE")
			return bad
		}
		fmt.Println(role, "NEW_CHILD_ONLY")
		return result{shape: "NESTED", severity: sev}
	default:
		fmt.Println(role, "UNEXPECTED_LAYOUT")
		return bad
	}
}

var tagPattern = regexp.MustCompile("^\\.layolink-new-[0-9a-f]{32}$")

func marker(f *os.File) (string, string) {
	// Never open or stat a business file. Inspect only marker directory metadata.
	names, e := f.Readdirnames(257)
	if (e != nil && e != io.EOF) || len(names) > 256 {
		return "", "ENUM_LIMIT_OR_ERROR"
	}
	tag := ""
	for _, name := range names {
		if strings.HasPrefix(name, ".layolink-empty-") {
			return "", "INTERRUPTED"
		}
		if !strings.HasPrefix(name, ".layolink-new-") {
			continue
		}
		if tag != "" || !tagPattern.MatchString(name) {
			return "", "TAG_INVALID"
		}
		var st unix.Stat_t
		if unix.Fstatat(int(f.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || classify(st) != "OWNED" {
			return "", "TAG_INVALID"
		}
		tag = name
	}
	if tag == "" || len(names) < 2 {
		return "", "INCOMPLETE"
	}
	return tag, ""
}

func afterDrop(root, role, shape string) result {
	bad := result{shape: "INVALID", severity: blocked}
	f, st, why := openChecked(unix.AT_FDCWD, root, shape == "FLAT")
	if why != "" {
		fmt.Println(role+"_OUT", why, "ATTR_VIEWS_UNTESTED")
		return bad
	}
	defer f.Close()
	fmt.Println(role+"_OUT", "OPEN_OK")
	if shape == "INVALID" {
		fmt.Println(role, "LAYOUT_STOP")
		return bad
	}
	if (shape == "FLAT" && classify(st) != "OWNED") || (shape != "FLAT" && classify(st) != "NEW") {
		fmt.Println(role, "CHANGED")
		return bad
	}
	sev := meta(f, role+"_OUT", shape != "FLAT", true)
	dir, ds := f, st
	if shape == "EMPTY" {
		var c unix.Stat_t
		if unix.Fstatat(int(f.Fd()), child, &c, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT || !unchanged(f, st) {
			fmt.Println(role, "CHANGED_OR_TRAVERSE_FAILED")
			return bad
		}
		fmt.Println(role+"_IN", "ABSENT OPEN_UNTESTED")
		return result{shape: shape, severity: sev}
	}
	if shape == "NESTED" {
		dir, ds, why = openChecked(int(f.Fd()), child, true)
		if why != "" {
			fmt.Println(role+"_IN", why, "ATTR_VIEWS_UNTESTED")
			return bad
		}
		defer dir.Close()
		if classify(ds) != "OWNED" {
			fmt.Println(role, "CHILD_UNSAFE")
			return bad
		}
		fmt.Println(role+"_IN", "OPEN_OK")
		sev = max(sev, meta(dir, role+"_IN", false, true))
	}
	tag, why := marker(dir)
	if why != "" {
		fmt.Println(role, why)
		return bad
	}
	if !unchanged(dir, ds) || !unchanged(f, st) {
		fmt.Println(role, "CHANGED")
		return bad
	}
	return result{shape: shape, tag: tag, severity: sev}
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
		fmt.Println("R10_READ_ONLY WRITE_DB_KEYS_GRANTS_INHERIT_SHARE_UNTESTED")
		identity()
		mounts(mode == "pair")
		if mode == "identity" {
			drop("identity-done")
		}
		fmt.Println("M00_READ_ONLY_OK")
		a := beforeDrop(roots[0], "A")
		b := beforeDrop(roots[1], "B")
		drop(fmt.Sprintf("pair-done:%s:%s:%d", a.shape, b.shape, max(a.severity, b.severity)))
	case "identity-done":
		verify()
		fmt.Println("R01_MOUNTS_UNTESTED")
	default:
		fields := strings.Split(mode, ":")
		require(len(fields) == 4 && fields[0] == "pair-done", "S00_MODE")
		for _, v := range fields[1:3] {
			require(v == "EMPTY" || v == "FLAT" || v == "NESTED" || v == "INVALID", "S00_MODE")
		}
		require(fields[3] == "0" || fields[3] == "1" || fields[3] == "2", "S00_MODE")
		verify()
		mounts(true)
		a := afterDrop(roots[0], "A", fields[1])
		b := afterDrop(roots[1], "B", fields[2])
		sev := max(a.severity, b.severity, int(fields[3][0]-'0'))
		if a.shape != b.shape || a.tag != b.tag {
			stop("R12_PAIR_CONFLICT")
		}
		if sev == blocked {
			stop("R12_VISIBLE_STOP")
		}
		if a.shape == "EMPTY" {
			fmt.Println("L00_BOTH_EMPTY TAG_NOT_APPLICABLE")
		} else {
			fmt.Println("L01_TAG_SHAPE_MATCH CORE_BINDING_UNTESTED")
		}
		if sev == pending {
			fmt.Println("R13_REVIEW_REQUIRED ACCESS_NOT_CERTIFIED")
			os.Exit(3)
		}
		fmt.Println("R11_NO_OBSERVED_CONFLICT ACCESS_NOT_CERTIFIED")
	}
}
