package main

import (
	"fmt"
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
			os.Exit(1)
		}
	}()
	groups, e := os.Getgroups()
	must(e)
	require(len(groups) == 0)
	unix.Umask(0077)
	if create {
		checkRoots()
		for _, p := range storagePaths {
			entries, e := os.ReadDir(p)
			must(e)
			require(len(entries) == 0)
		}
		tag := blankPrefix + secret(16)
		for _, p := range storagePaths {
			must(os.Mkdir(path.Join(p, tag), 0700))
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
	require(os.Geteuid() == 1000 && os.Getegid() == 1000)
	checkSiblings()
	for _, p := range storagePaths {
		secureNode(p, true)
		dir, e := os.Open(p)
		must(e)
		defer dir.Close()
		fd := int(dir.Fd())
		require(dedicatedMount(fd, path.Base(p)))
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
	tag := ""
	for _, p := range storagePaths {
		entries, e := os.ReadDir(p)
		must(e)
		found := storageTag(entries)
		require(tag == "" || tag == found)
		tag = found
		secureNode(path.Join(p, tag), true)
	}
	if strings.HasPrefix(tag, blankPrefix) {
		if consume {
			for _, p := range storagePaths {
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
	secureNode("/private/layolink", true)
	for _, p := range []string{"/data/sync.db", "/data/.layolink-volume", "/private/layolink/master", "/private/layolink/volumes", "/private/layolink/console"} {
		secureNode(p, false)
	}
	if _, e := os.Lstat("/private/layolink/admin"); os.IsNotExist(e) {
		secureNode("/private/layolink/claim-pending", false)
	} else {
		secureNode("/private/layolink/admin", false)
	}
	return false
}
