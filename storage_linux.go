package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"regexp"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const blankPrefix = ".layolink-empty-"
const pairedPrefix = ".layolink-new-"

var pairName = regexp.MustCompile("^" + regexp.QuoteMeta(pairedPrefix) + "[0-9a-f]{32}$")
var storagePaths = []string{"/data", "/private"}

func workRoots() []string {
	return []string{path.Join("/data", storageSub), path.Join("/private", storageSub)}
}

// The parent can adjust only pristine root-owned mounts. Existing 0700
// directories are opened by the unprivileged child, never with DAC override.
func storageInit() {
	defer func() {
		if recover() != nil {
			fmt.Fprintln(os.Stderr, "初始化失败：请核对 data 与 private 是否为同一项目的安全空目录或原配对目录，勿删除或混用。")
			os.Exit(1)
		}
	}()
	require(os.Geteuid() == 0 && os.Getegid() == 0 && initPrivileges())
	mode := "check-storage"
	if prepareStorage() {
		mode = "mark-storage"
	}
	cmd := exec.Command("/layolink", mode)
	cmd.Env = []string{}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1000, Gid: 1000}}
	must(cmd.Run())
	fmt.Println("data + private · UID 1000 可写，配对检查通过")
}

func prepareStorage() bool {
	checkSiblings()
	dirs := []*os.File{}
	var before []unix.Stat_t
	for _, p := range storagePaths {
		fd, e := unix.Open(p, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		must(e)
		handle := os.NewFile(uintptr(fd), p)
		defer handle.Close()
		var s unix.Stat_t
		must(unix.Fstat(fd, &s))
		require(dedicatedMount(fd, path.Base(p)))
		if s.Uid == 0 {
			dir, e := os.Open(p)
			must(e)
			defer dir.Close()
			f := int(dir.Fd())
			must(unix.Flock(f, unix.LOCK_EX|unix.LOCK_NB))
			st, ok := inspectDirectory(dir, path.Base(p), 0)
			require(ok && st.Dev == s.Dev && st.Ino == s.Ino)
			dirs = append(dirs, dir)
			before = append(before, st)
		} else {
			require(s.Uid == 1000 && s.Gid == 1000 && s.Mode == unix.S_IFDIR|0700)
		}
	}
	require(len(dirs) == 0 || len(dirs) == 2)
	if len(dirs) == 2 {
		for i, d := range dirs {
			now, ok := inspectDirectory(d, path.Base(d.Name()), 0)
			require(ok && now.Ctim == before[i].Ctim)
		}
		for _, d := range dirs {
			must(d.Chmod(0700))
			must(d.Chown(1000, 1000))
		}
	}
	return len(dirs) == 2
}

func storageChild(create bool) {
	defer func() {
		if recover() != nil {
			fmt.Fprintln(os.Stderr, "STORAGE", storageCode)
			os.Exit(1)
		}
	}()
	groups, e := os.Getgroups()
	must(e)
	require(len(groups) == 0)
	unix.Umask(0077)
	if create {
		checkRoots()
		storageCode = "PAIR_NOT_EMPTY"
		for _, p := range workRoots() {
			entries, e := storageEntries(p)
			must(e)
			require(len(entries) == 0)
		}
		if managedStorage {
			managedAnonymousChecks()
			for i := range storagePaths {
				managedChildAction(i, func(dir *os.File) { managedWriteProbe(dir, []string{"A", "B"}[i]) })
			}
		}
		tag := blankPrefix + secret(16)
		storageCode = "PAIR_MARK"
		for i, p := range workRoots() {
			if managedStorage {
				managedChildAction(i, func(dir *os.File) {
					storageCode = "PAIR_MARK"
					entries, e := dir.ReadDir(1)
					require(len(entries) == 0 && e == io.EOF)
					must(unix.Mkdirat(int(dir.Fd()), tag, 0700))
					must(dir.Sync())
				})
			} else {
				must(os.Mkdir(path.Join(p, tag), 0700))
			}
		}
	}
	checkStorage(false)
}

func checkSiblings() {
	table, e := os.ReadFile("/proc/self/mountinfo")
	must(e)
	verifySiblings(string(table))
}

func verifySiblings(table string) {
	parent := ""
	for _, p := range storagePaths {
		count := 0
		for line := range strings.SplitSeq(table, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 6 {
				continue
			}
			require(!strings.HasPrefix(fields[4], p+"/"))
			if fields[4] == p {
				key := fields[2] + ":" + path.Dir(fields[3])
				require(parent == "" || parent == key)
				parent = key
				count++
			}
		}
		require(count == 1)
	}
}

func checkRoots() {
	storageCode = "PAIR_ROOT"
	require(os.Geteuid() == 1000 && os.Getegid() == 1000)
	checkSiblings()
	if managedStorage {
		verifyManagedPair()
		return
	}
	for i, p := range workRoots() {
		if storageSub != "" {
			verifyOuter(i)
		}
		role := []string{"A", "B"}[i]
		storageCode = role + "_NODE"
		secureNode(p, true)
		dir, e := os.Open(p)
		must(e)
		defer dir.Close()
		fd := int(dir.Fd())
		if storageSub == "" {
			require(dedicatedMount(fd, path.Base(p)))
		}
		storageCode = role + "_WRITE_PROBE"
		probe, e := unix.Openat(fd, ".", unix.O_TMPFILE|unix.O_EXCL|unix.O_WRONLY|unix.O_CLOEXEC, 0600)
		must(e)
		must(unix.Close(probe))
	}
}

func secureNode(p string, dir bool) {
	var st unix.Stat_t
	must(unix.Lstat(p, &st))
	require(st.Uid == 1000 && st.Gid == 1000)
	if dir {
		require(st.Mode == unix.S_IFDIR|0700)
	} else {
		require(st.Mode == unix.S_IFREG|0600 && st.Nlink == 1 && st.Size > 0)
	}
	if managedStorage {
		prev := storageCode
		f := managedOpen(p, dir)
		defer f.Close()
		fd := int(f.Fd())
		confirmAt(unix.AT_FDCWD, p, fd, st)
		_, _, policy := readACL(fd, dir, false, "NODE")
		storageCode = prev
		confirmAt(unix.AT_FDCWD, p, fd, st)
		bootstrapInventory.observe(p, phaseObject{Node: phaseStat(st), Size: st.Size, Policy: policy})
		return
	}
	if storageSub != "" {
		fd, e := unix.Open(p, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		must(e)
		defer unix.Close(fd)
		prev := storageCode
		checkACL(fd, dir, false, "NODE")
		storageCode = prev
		return
	}
	n, e := unix.Llistxattr(p, nil)
	must(e)
	require(n == 0)
}

func storageTag(entries []os.DirEntry) string {
	tag := ""
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, blankPrefix) || strings.HasPrefix(name, pairedPrefix) {
			require(tag == "" && entry.IsDir() && pairName.MatchString(strings.Replace(name, blankPrefix, pairedPrefix, 1)))
			tag = name
		}
	}
	require(tag != "" && (!strings.HasPrefix(tag, blankPrefix) || len(entries) == 1))
	return tag
}

// Recheck from the server too: a restart may bypass Compose dependencies.
// Consume the blank pair once, before the vault can create any keys.
func checkStorage(consume bool) bool {
	checkRoots()
	if managedStorage && !managedEnrollment {
		bootstrapInventory.begin()
	}
	tag := ""
	roots := workRoots()
	for i, p := range roots {
		storageCode = []string{"A_TAG", "B_TAG"}[i]
		entries, e := storageEntries(p)
		must(e)
		found := storageTag(entries)
		storageCode = "PAIR_MISMATCH"
		require(tag == "" || tag == found)
		tag = found
		secureNode(path.Join(p, tag), true)
		if managedStorage {
			managedTree(p, tag, []string{"A", "B"}[i], i == 1)
		}
	}
	if managedStorage && consume {
		activePairTag = strings.Replace(tag, blankPrefix, pairedPrefix, 1)
	}
	if strings.HasPrefix(tag, blankPrefix) {
		storageCode = "PAIR_INCOMPLETE"
		require(storageSub == "" || newIsolated)
		if consume {
			require(!managedStorage || managedEnrollment)
			for i, p := range roots {
				if managedStorage {
					managedChildAction(i, func(dir *os.File) {
						storageCode = "PAIR_INCOMPLETE"
						fd := int(dir.Fd())
						secureNode(path.Join(p, tag), true)
						must(unix.Renameat2(fd, tag, fd, strings.Replace(tag, blankPrefix, pairedPrefix, 1), unix.RENAME_NOREPLACE))
						must(dir.Sync())
					})
					continue
				}
				d, e := os.Open(p)
				must(e)
				fd := int(d.Fd())
				must(unix.Renameat2(fd, tag, fd, strings.Replace(tag, blankPrefix, pairedPrefix, 1), unix.RENAME_NOREPLACE))
				must(d.Sync())
				must(d.Close())
			}
		}
		return true
	}
	storageCode = "PAIR_CORE"
	require(!managedStorage || !managedEnrollment)
	vaultDir := path.Join(roots[1], "layolink")
	secureNode(vaultDir, true)
	for _, p := range []string{path.Join(roots[0], "sync.db"), path.Join(roots[0], ".layolink-volume"), path.Join(vaultDir, "master"), path.Join(vaultDir, "volumes"), path.Join(vaultDir, "console")} {
		secureNode(p, false)
	}
	storageCode = "PAIR_ADMIN"
	if _, e := os.Lstat(path.Join(vaultDir, "admin")); os.IsNotExist(e) {
		secureNode(path.Join(vaultDir, "claim-pending"), false)
	} else {
		secureNode(path.Join(vaultDir, "admin"), false)
	}
	if managedStorage {
		verifyManagedPair()
		bootstrapInventory.finish()
	}
	return false
}
