package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path"
	"strings"

	"golang.org/x/sys/unix"
)

const isolatedDir = ".layolink-store"

// Linux POSIX ACL xattr v2, little endian. Validate the canonical order,
// IDs and mask rather than treating a name containing "acl" as authority.
// maxOther bounds effective rights for all non-owner users and groups.
// A default ACL must also be safe if used as a new directory's access ACL.
func safeACL(raw []byte, owner, maxOther uint16) bool {
	le := binary.LittleEndian
	if len(raw) < 28 || (len(raw)-4)%8 != 0 || le.Uint32(raw) != 2 {
		return false
	}
	const none = ^uint32(0)
	var prev, mask, union uint16
	var last uint32
	group, named, masked := false, false, false
	for b := raw[4:]; len(b) > 0; b = b[8:] {
		tag, perm, id := le.Uint16(b), le.Uint16(b[2:]), le.Uint32(b[4:])
		if perm > 7 || tag < prev || (prev == 0 && tag != 1) {
			return false
		}
		if tag == 2 || tag == 8 {
			if id == none || (prev == tag && id <= last) {
				return false
			}
			named = true
		} else if id != none || prev == tag {
			return false
		}
		switch tag {
		case 1:
			if perm != owner {
				return false
			}
		case 2, 4, 8:
			if tag == 4 {
				group = true
			}
			union |= perm
		case 16:
			masked = true
			mask = perm
		case 32:
			if perm & ^maxOther != 0 {
				return false
			}
		default:
			return false
		}
		prev, last = tag, id
	}
	if prev != 32 || !group || (named && !masked) {
		return false
	}
	if masked {
		union &= mask
	}
	return union & ^maxOther == 0
}

// At the mount root the service is not the owner or a member of group
// zero. A named UID takes precedence over a matching GID, then other.
// Only call after validating the ACL encoding and canonical ordering.
func serviceTraversal(raw []byte) bool {
	le := binary.LittleEndian
	var user, group, other, mask uint16 = 8, 8, 0, 7
	for b := raw[4:]; len(b) > 0; b = b[8:] {
		tag, perm, id := le.Uint16(b), le.Uint16(b[2:]), le.Uint32(b[4:])
		switch {
		case tag == 2 && id == 1000:
			user = perm
		case tag == 8 && id == 1000:
			group = perm
		case tag == 16:
			mask = perm
		case tag == 32:
			other = perm
		}
	}
	if user != 8 {
		return user&mask == 5
	}
	if group != 8 {
		return group&mask == 5
	}
	return other == 5
}

// Strict mode accepts only POSIX ACLs. In NAS-managed mode also check
// visible local grants, leaving external sharing to the administrator.
// Never rewrite, remove or log any attributes.
// A private node must have owner-only effective access, even for named IDs.
func checkACL(fd int, dir, outer bool, role string) (bool, []byte) {
	attrs, inherited, _ := readACL(fd, dir, outer, role)
	return attrs, inherited
}

func readACL(fd int, dir, outer bool, role string) (bool, []byte, phaseReceipt) {
	return aclInspection{&storageCode}.readACL(fd, dir, outer, role)
}

func (c aclInspection) readACL(fd int, dir, outer bool, role string) (bool, []byte, phaseReceipt) {
	names := make([]byte, 65536)
	*c.stage = role + "_ATTR_READ"
	n, e := unix.Flistxattr(fd, names)
	must(e)
	var inherited []byte
	var policy phaseReceipt
	keys := strings.Split(strings.TrimSuffix(string(names[:n]), "\x00"), "\x00")
	if managedStorage {
		// Keep managed and strict processing separate, including in
		// the probe and every subsequent private-file write.
		policy = c.managedMetadata(fd, keys, dir, outer, role)
		return false, nil, policy
	}
	for _, key := range keys {
		if key == "" {
			continue
		}
		*c.stage = role + "_ATTR_UNKNOWN"
		require(key == accessACL || (dir && key == defaultACL))
		buf := make([]byte, 65536)
		*c.stage = role + "_ACL_READ"
		length, e := c.storageAttribute(fd, key, buf)
		must(e)
		buf = buf[:length]
		owner, others := uint16(7), uint16(0)
		if !dir {
			owner = 6
		}
		*c.stage = role + "_ACL_ACCESS"
		if outer {
			others = 5
		}
		if key == defaultACL {
			*c.stage = role + "_ACL_DEFAULT"
			others = 5
			inherited = buf
		}
		require(safeACL(buf, owner, others))
		if outer && key == accessACL {
			*c.stage = role + "_TRAVERSE"
			require(serviceTraversal(buf))
		}
	}
	return n != 0, inherited, policy
}

type outerDir struct {
	dir       *os.File
	state     unix.Stat_t
	policy    phaseReceipt
	attrs     bool
	inherited []byte
	existing  bool
	role      string
}

func (d *outerDir) verify() {
	fd := int(d.dir.Fd())
	storageCode = d.role + "_ROOT_MODE"
	var s unix.Stat_t
	must(unix.Fstat(fd, &s))
	// Group-class mode bits mirror the POSIX ACL mask. No other principal
	// may rename/replace the new child, including via a named ACL entry.
	require(s.Uid == 0 && s.Gid == 0 && s.Mode == unix.S_IFDIR|0755)
	label := d.role
	if managedStorage {
		label += "_OUT"
		if serviceMode == phaseNew || serviceMode == phaseReopen || serviceMode == phaseHealth {
			label = d.role + "_RUN_OUT"
		}
	}
	attrs, inherited, policy := readACL(fd, true, true, label)
	storageCode = d.role + "_ROOT_CHANGED"
	if d.state.Ino != 0 {
		require(s.Dev == d.state.Dev && s.Ino == d.state.Ino && s.Ctim == d.state.Ctim &&
			policy == d.policy)
		if !managedStorage {
			require(attrs == d.attrs && bytes.Equal(inherited, d.inherited))
		}
	}
	d.state = s
	d.policy = policy
	d.attrs = attrs
	d.inherited = inherited
}

func (d *outerDir) inspect() {
	d.verify()
	storageCode = d.role + "_NOT_EMPTY"
	entries, err := d.dir.Readdirnames(2)
	require(err == nil || err == io.EOF)
	require(len(entries) == 0 || len(entries) == 1 && entries[0] == isolatedDir)
	d.existing = len(entries) == 1
	d.verify()
}

func (d *outerDir) create() (phaseNode, phaseReceipt) {
	d.verify()
	storageCode = d.role + "_CREATE"
	fd := int(d.dir.Fd())
	must(unix.Mkdirat(fd, isolatedDir, 0700))
	child, e := unix.Openat(fd, isolatedDir, unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	must(e)
	defer unix.Close(child)
	var s unix.Stat_t
	must(unix.Fstat(child, &s))
	require(s.Uid == 0 && s.Gid == 0 && s.Mode == unix.S_IFDIR|0700 && s.Dev == d.state.Dev)
	label := d.role
	if managedStorage {
		label += "_MAKE"
	}
	_, inherited, policy := readACL(child, true, false, label)
	if !managedStorage {
		storageCode = d.role + "_INHERIT"
		require(bytes.Equal(inherited, d.inherited))
	}
	if managedStorage {
		confirmAt(fd, isolatedDir, child, s)
	}
	// The only ownership change is on our freshly created, pinned child.
	must(unix.Fchown(child, 1000, 1000))
	must(unix.Fsync(child))
	must(d.dir.Sync())
	if !managedStorage {
		return phaseNode{}, phaseReceipt{}
	}
	var after unix.Stat_t
	must(unix.Fstat(child, &after))
	require(after.Dev == s.Dev && after.Ino == s.Ino && after.Uid == 1000 && after.Gid == 1000 && after.Mode == unix.S_IFDIR|0700)
	confirmAt(fd, isolatedDir, child, after)
	return phaseStat(after), policy
}

// The original flat layout remains unchanged for ordinary mounts. A nested
// layout is selected as a pair if either root has an ACL or a prior child.
func isolatedPair() (nested, fresh bool) {
	storageCode = "MOUNT_PAIR"
	checkSiblings()
	var dirs []*outerDir
	for i, p := range storagePaths {
		role := []string{"A", "B"}[i]
		storageCode = role + "_MOUNT"
		fd, e := unix.Open(p, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		must(e)
		defer unix.Close(fd)
		require(dedicatedMount(fd, path.Base(p)))
		var st unix.Stat_t
		must(unix.Fstat(fd, &st))
		if st.Uid == 1000 {
			storageCode = role + "_OWNED_MODE"
			require(st.Gid == 1000 && st.Mode == unix.S_IFDIR|0700)
			continue
		}
		storageCode = role + "_ROOT_MODE"
		require(st.Uid == 0 && st.Gid == 0 && st.Mode == unix.S_IFDIR|0755)
		f, e := unix.Open(p, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		must(e)
		dir := os.NewFile(uintptr(f), p)
		defer dir.Close()
		storageCode = role + "_BUSY"
		must(unix.Flock(f, unix.LOCK_EX|unix.LOCK_NB))
		d := &outerDir{dir: dir, role: role}
		d.inspect()
		require(st.Dev == d.state.Dev && st.Ino == d.state.Ino)
		dirs = append(dirs, d)
	}
	if len(dirs) == 0 {
		return false, false
	}
	storageCode = "PAIR_PARTIAL"
	require(len(dirs) == 2 && dirs[0].existing == dirs[1].existing)
	if dirs[0].existing {
		return true, false
	}
	if !dirs[0].attrs && !dirs[1].attrs {
		return false, false
	}
	for _, d := range dirs {
		d.verify()
	}
	for _, d := range dirs {
		d.create()
	}
	return true, true
}

// Recheck traversal, absence of replacement rights and actual child grants
// after the all-thread drop. A failed partial creation is never completed
// by guessing whether an existing child was originally empty.
func verifyOuter(i int) {
	p := storagePaths[i]
	role := []string{"A", "B"}[i]
	storageCode = role + "_TRAVERSE"
	dir := openPhaseDirectory(p)
	defer dir.Close()
	fd := int(dir.Fd())
	require(dedicatedMount(fd, path.Base(p)))
	d := outerDir{dir: dir, role: role}
	d.inspect()
	storageCode = role + "_CHILD"
	require(d.existing)
	child, e := unix.Openat(fd, isolatedDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	must(e)
	defer unix.Close(child)
	var s unix.Stat_t
	must(unix.Fstat(child, &s))
	require(s.Uid == 1000 && s.Gid == 1000 && s.Mode == unix.S_IFDIR|0700 && s.Dev == d.state.Dev)
	label := role
	if managedStorage {
		label += "_IN"
	}
	_, inherited, policy := readACL(child, true, false, label)
	if managedStorage {
		storageCode = role + "_CHILD_CHANGED"
		confirmAt(fd, isolatedDir, child, s)
		require(phaseStat(s) == serviceView.Sides[i].Child && d.policy == serviceView.Sides[i].Policy && phaseStat(d.state) == serviceView.Sides[i].Root)
		require(!innerChecked[i] || policy == innerPolicy[i])
		innerPolicy[i], innerChecked[i] = policy, true
	}
	if !managedStorage {
		storageCode = role + "_INHERIT"
		require(bytes.Equal(inherited, d.inherited))
	}
	d.verify()
}
