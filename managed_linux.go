package main

import (
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path"
	"strings"

	"golang.org/x/sys/unix"
)

// Centralize every xattr value read. Never query even the length of an
// inheritance, archive or arbitrary user attribute in delegated mode.
func (c aclInspection) storageAttribute(fd int, key string, buf []byte) (int, error) {
	if managedStorage {
		require(key == ugSelf || key == accessACL)
	}
	return unix.Fgetxattr(fd, key, buf)
}

func (c aclInspection) managedMetadata(fd int, keys []string, dir, outer bool, role string) phaseReceipt {
	read := func(key string, buf []byte) (int, error) {
		return c.storageAttribute(fd, key, buf)
	}
	policy := c.readManagedMetadata(keys, outer, role, read)
	return c.directPOSIX(keys, dir, outer, role, policy, read)
}

func (c aclInspection) directPOSIX(keys []string, dir, outer bool, role string, policy phaseReceipt, read func(string, []byte) (int, error)) phaseReceipt {
	listed := false
	for _, k := range keys {
		if k == accessACL {
			*c.stage = role + "_ACL_ACCESS"
			require(!listed)
			listed = true
		}
	}
	if !listed {
		return policy
	}
	buf := make([]byte, 65536)
	defer clear(buf)
	where := role + "_ACL_ACCESS"
	*c.stage = where
	n, err := read(accessACL, buf)
	if err != nil {
		c.stop(where, ugReadFailure(err))
	}
	if n <= 0 || n > len(buf) {
		c.stop(where, "SIZE")
	}
	owner, others := uint16(7), uint16(0)
	if !dir {
		owner = 6
	}
	if outer {
		others = 5
	}
	require(safeACL(buf[:n], owner, others))
	if outer {
		*c.stage = role + "_TRAVERSE"
		require(serviceTraversal(buf[:n]))
	}
	h := sha256.New()
	proofField(h, policy[:])
	proofField(h, buf[:n])
	return phaseReceipt(h.Sum(nil))
}

// All four inputs must be separate local bind roots from one project.
// Only Apps and backups may be read-only, independently of core storage.
// The host still owns ancestor and share configuration outside these mounts.
func managedMounts() phaseReceipt {
	h := sha256.New()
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
		id := mountID(fd)
		require(id != "" && localBind(string(table), id, name, name == "Apps" || name == "backups"))
		proofField(h, []byte(id))
		var fs unix.Statfs_t
		must(unix.Fstatfs(fd, &fs))
		must(binary.Write(h, binary.LittleEndian, uint64(fs.Flags)&unix.ST_RDONLY))
		var s unix.Stat_t
		must(unix.Fstat(fd, &s))
		key := [2]uint64{uint64(s.Dev), s.Ino}
		require(!seen[key])
		seen[key] = true
		must(binary.Write(h, binary.LittleEndian, key))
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
	return phaseReceipt(h.Sum(nil))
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
	child, e := unix.Openat(parent, name, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	must(e)
	defer unix.Close(child)
	var d unix.Stat_t
	must(unix.Fstat(child, &d))
	require(d.Uid == 1000 && d.Gid == 1000 && d.Mode == unix.S_IFDIR|0700)
	defer func() {
		var current unix.Stat_t
		must(unix.Fstat(child, &current))
		require(current.Dev == d.Dev && current.Ino == d.Ino)
		confirmAt(parent, name, child, current)
		must(unix.Unlinkat(parent, name, unix.AT_REMOVEDIR))
		must(dir.Sync())
	}()
	checkACL(child, true, false, role+"_NEW_DIR")
	storageCode = role + "_FILE_OP"
	src, dst := "check", "renamed"
	fd, e := unix.Openat(child, src, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	must(e)
	defer unix.Close(fd)
	var f unix.Stat_t
	must(unix.Fstat(fd, &f))
	require(f.Uid == 1000 && f.Gid == 1000 && f.Mode == unix.S_IFREG|0600 && f.Nlink == 1 && f.Dev == d.Dev)
	defer func() {
		var current unix.Stat_t
		must(unix.Fstat(fd, &current))
		require(current.Dev == f.Dev && current.Ino == f.Ino && current.Nlink == 1)
		confirmAt(child, src, fd, current)
		must(unix.Unlinkat(child, src, 0))
		must(unix.Fsync(child))
	}()
	checkACL(fd, false, false, role+"_NEW_FILE")
	storageCode = role + "_FILE_OP"
	n, e := unix.Write(fd, []byte{42})
	must(e)
	require(n == 1)
	must(unix.Fsync(fd))
	var current unix.Stat_t
	must(unix.Fstat(fd, &current))
	confirmAt(child, src, fd, current)
	must(unix.Renameat2(child, src, child, dst, unix.RENAME_NOREPLACE))
	src = dst
	must(unix.Fsync(child))
	r, e := unix.Openat(child, src, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	must(e)
	defer unix.Close(r)
	must(unix.Fstat(fd, &current))
	confirmAt(child, src, r, current)
	var buf [2]byte
	n, e = unix.Read(r, buf[:])
	must(e)
	require(n == 1 && buf[0] == 42)
}

// Rebuilt pairs receive the same metadata screening on ancillary private
// files as on the core. Below the vault only the fixed, one-level route
// journals are valid. Reject links, aliases and unexpected nesting before opening
// the application database or the vault. No existing inode is modified.
func managedTree(p, tag, role string, private bool) {
	entries, e := storageEntries(p)
	must(e)
	for _, entry := range entries {
		storageCode = role + "_TREE"
		name := entry.Name()
		file := path.Join(p, name)
		if entry.IsDir() {
			require(name == tag || private && name == "layolink")
			secureNode(file, true)
			if name == tag {
				children, e := storageEntries(file)
				must(e)
				require(len(children) == 0)
			} else {
				managedVaultTree(file)
			}
			continue
		}
		secureNode(file, false)
	}
}

// Validate actual access on newly created private files before putting
// a key, binding, certificate or settings into them. Recheck the same file
// before committing a staged write. This entry can be used concurrently.
func checkManagedOutput(f *os.File) (err error) {
	if !managedStorage {
		return nil
	}
	parent := path.Dir(f.Name())
	home := "/private/" + isolatedDir + "/layolink"
	if strings.HasPrefix(parent, home+"/") {
		// Nested records must use the pinned journal writer, never an
		// unchecked path-based temporary file.
		return unix.EACCES
	}
	if parent != home && parent != "/data/"+isolatedDir {
		return nil
	}
	defer func() {
		if recover() != nil {
			err = unix.EACCES
		}
	}()
	managedOutputAt(unix.AT_FDCWD, f.Name(), int(f.Fd()))
	return nil
}

func managedOutputAt(parent int, name string, fd int) phaseObject {
	var st unix.Stat_t
	must(unix.Fstat(fd, &st))
	require(st.Uid == 1000 && st.Gid == 1000 && st.Mode == unix.S_IFREG|0600 && st.Nlink == 1)
	var stage string
	_, _, policy := aclInspection{&stage}.readACL(fd, false, false, "NODE")
	confirmAt(parent, name, fd, st)
	return phaseObject{Node: phaseStat(st), Size: st.Size, Policy: policy}
}
