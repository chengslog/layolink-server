package main

import (
	"encoding/binary"
	"os"
	"path"
	"strings"

	"golang.org/x/sys/unix"
)

// Opt-in by an explicit startup command only. Never infer delegation from an
// environment variable, metadata, firmware name, or a previously written file.
// Enrollment and reopening are different operations, including on an empty pair.
var managedStorage, managedEnrollment bool

const (
	ugBit     = "ug.archive_bit"
	ugVersion = "ug.archive_version"
	ugTime    = "ug.create_time"
	ugSelf    = "system.ugacl_self"
	ugMerged  = "system.ugacl_inherit"
	ugPseudo  = "system.ugacl_pseudo_inherit_only"

	ugReadOnly   = 1 << 5
	ugInherits   = 1 << 6
	ugGroupOwner = 1 << 7
	ugHasACL     = 1 << 8
	ugEnabled    = 1 << 9
)

// UGREEN kernel-6.12 c75c5abd, include/uapi/linux/{stat,ugacl}.h.
// This recognizes a deliberately small subset, not an effective-access
// evaluator. No deny ordering, group membership or owner substitution is
// inferred. A visible grant to others on a private or inheritable object
// cannot be overruled by a NAS administrator's delegation.
func managedACE(raw []byte, outer bool) bool {
	le := binary.LittleEndian
	if len(raw) < 24 || (len(raw)-4)%20 != 0 || le.Uint32(raw) != 1 {
		return false
	}
	for b := raw[4:]; len(b) > 0; b = b[20:] {
		tag, perm, flags, id := le.Uint16(b), le.Uint32(b[4:]), le.Uint16(b[8:]), le.Uint32(b[12:])
		if le.Uint16(b[2:]) != 0 || le.Uint16(b[10:]) != 0 || perm&^0x7fcf != 0 ||
			flags&^15 != 0 || flags&1 != 0 && flags&6 == 0 || tag&3 != 2 {
			return false
		}
		subject := tag &^ 3
		switch subject {
		case 4, 8:
			if id == ^uint32(0) {
				return false
			}
		case 16, 32, 64, 128:
			if id != ^uint32(0) {
				return false
			}
		default:
			return false
		}
		// The published set_default_ugacl also emits NO_PROPAGATE
		// alone for the creating user. Never generalize that to groups.
		if subject == 4 && (id == 0 || id == 1000) {
			continue
		}
		// Read/list/traverse of the outer directory only. Parent DELETE_CHILD
		// and child DELETE are separate capabilities in the UG kernel.
		if perm != 0 && (!outer || flags != 0 || perm&^0x1c5 != 0) {
			return false
		}
	}
	return true
}

func managedBits(raw []byte) (uint32, bool) {
	if len(raw) != 4 {
		return 0, false
	}
	bits := binary.LittleEndian.Uint32(raw)
	if bits&^0x7ff != 0 || bits&(ugReadOnly|ugGroupOwner) != 0 ||
		bits&(ugHasACL|ugInherits) != 0 && bits&ugEnabled == 0 {
		return 0, false
	}
	return bits, true
}

func absentUG(err error) bool { return err == unix.ENODATA || err == unix.EOPNOTSUPP }

// Query the three fixed kernel views even if listxattr omits virtual views.
// No arbitrary user-defined value, share metadata value or ID is logged.
// An ordinary Linux mount may lack the provider entirely. An active UGACL
// provider with a missing, unreadable or inconsistent view is not delegated.
func managedMetadata(fd int, keys []string, outer bool, role string) {
	listed := map[string]bool{}
	ug := false
	for _, k := range keys {
		storageCode = role + "_ATTR_UNKNOWN"
		if k == "" {
			continue
		}
		require(!listed[k])
		listed[k] = true
		switch k {
		case accessACL, defaultACL:
		case ugBit, ugVersion, ugTime, ugSelf, ugMerged, ugPseudo:
			ug = true
		default:
			require(false)
		}
	}
	checkUGViews(listed, ug, outer, role, func(key string, buf []byte) (int, error) {
		return unix.Fgetxattr(fd, key, buf)
	})
}

func checkUGViews(listed map[string]bool, ug, outer bool, role string, read func(string, []byte) (int, error)) {
	buf := make([]byte, 65536)
	storageCode = role + "_UG_FLAGS"
	n, e := read(ugBit, buf)
	var bits uint32
	if e == nil {
		b, ok := managedBits(buf[:n])
		require(ok)
		bits = b
		ug = true
	} else {
		require(!ug && absentUG(e))
	}
	active := bits&ugEnabled != 0
	for i, key := range []string{ugSelf, ugMerged, ugPseudo} {
		storageCode = role + []string{"_UG_SELF", "_UG_MERGED", "_UG_PSEUDO"}[i]
		n, e = read(key, buf)
		expected := listed[key] || (key == ugSelf && bits&ugHasACL != 0) || (key == ugMerged && active) || (key == ugPseudo && ug)
		if e != nil {
			require(!expected && absentUG(e))
			continue
		}
		// Empty pseudo-inheritance is a real successful empty projection.
		// It is never positive evidence of SMB or service rights.
		if n == 0 {
			require(key == ugPseudo || !expected)
			continue
		}
		require(ug && managedACE(buf[:n], outer && key != ugPseudo))
		if key == ugSelf {
			require(bits&ugHasACL != 0)
		}
		if key == ugMerged {
			require(active)
		}
	}
}

// All four inputs must be separate writable local bind roots from one project.
// The host still owns ancestor and share configuration outside these mounts.
func managedMounts() {
	storageCode = "NAS_MOUNTS"
	table, e := os.ReadFile("/proc/self/mountinfo")
	must(e)
	parent := ""
	seen := map[[2]uint64]bool{}
	for _, name := range []string{"data", "private", "Apps", "backups"} {
		target := "/" + strings.ToLower(name)
		fd, e := unix.Open(target, unix.O_DIRECTORY|unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		must(e)
		defer unix.Close(fd)
		require(dedicatedMount(fd, name))
		var s unix.Stat_t
		must(unix.Fstat(fd, &s))
		key := [2]uint64{uint64(s.Dev), s.Ino}
		require(!seen[key])
		seen[key] = true
		count := 0
		for line := range strings.SplitSeq(string(table), "\n") {
			f := strings.Fields(line)
			if len(f) < 6 {
				continue
			}
			require(!strings.HasPrefix(f[4], target+"/"))
			if f[4] == target {
				p := f[2] + ":" + path.Dir(f[3])
				require(parent == "" || p == parent)
				parent = p
				count++
			}
		}
		require(count == 1)
	}
}

// Verify real creation, private metadata, read-back, exclusive rename, unlink
// and directory durability at service identity. Only on empty, fresh children.
// The test carries no credentials and never targets an existing object.
func managedWriteProbe(dir *os.File, role string) {
	storageCode = role + "_FILE_OP"
	require(os.Geteuid() == 1000 && os.Getegid() == 1000 && managedEnrollment && newIsolated)
	parent := int(dir.Fd())
	name := ".check-" + secret(16)
	must(unix.Mkdirat(parent, name, 0700))
	defer func() { must(unix.Unlinkat(parent, name, unix.AT_REMOVEDIR)); must(dir.Sync()) }()
	child, e := unix.Openat(parent, name, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	must(e)
	defer unix.Close(child)
	var d unix.Stat_t
	must(unix.Fstat(child, &d))
	require(d.Uid == 1000 && d.Gid == 1000 && d.Mode == unix.S_IFDIR|0700)
	checkACL(child, true, false, role+"_NEW_DIR")
	storageCode = role + "_FILE_OP"
	src, dst := "check", "renamed"
	fd, e := unix.Openat(child, src, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	must(e)
	defer func() { must(unix.Unlinkat(child, src, 0)); must(unix.Fsync(child)) }()
	defer unix.Close(fd)
	var f unix.Stat_t
	must(unix.Fstat(fd, &f))
	require(f.Uid == 1000 && f.Gid == 1000 && f.Mode == unix.S_IFREG|0600 && f.Nlink == 1 && f.Dev == d.Dev)
	checkACL(fd, false, false, role+"_NEW_FILE")
	storageCode = role + "_FILE_OP"
	n, e := unix.Write(fd, []byte{42})
	must(e)
	require(n == 1)
	must(unix.Fsync(fd))
	must(unix.Renameat2(child, src, child, dst, unix.RENAME_NOREPLACE))
	src = dst
	must(unix.Fsync(child))
	r, e := unix.Openat(child, src, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	must(e)
	defer unix.Close(r)
	var buf [2]byte
	n, e = unix.Read(r, buf[:])
	must(e)
	require(n == 1 && buf[0] == 42)
}

// Rebuilt pairs receive the same metadata screening on ancillary private
// files as on the core. Only the marker and the vault may be subdirectories.
// Reject links, aliases, special nodes and unexpected nesting before opening
// the application database or the vault. No existing inode is modified.
func managedTree(p, tag, role string, private bool) {
	entries, e := os.ReadDir(p)
	must(e)
	for _, entry := range entries {
		storageCode = role + "_TREE"
		name := entry.Name()
		file := path.Join(p, name)
		if entry.IsDir() {
			require(name == tag || private && name == "layolink")
			secureNode(file, true)
			if name == tag {
				children, e := os.ReadDir(file)
				must(e)
				require(len(children) == 0)
			} else {
				managedTree(file, "", role, false)
			}
			continue
		}
		secureNode(file, false)
	}
}
