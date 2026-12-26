package main

import (
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const startupCaps = directoryCaps | 1<<unix.CAP_SETPCAP

// Docker health checks use the configured container user, not PID 1's
// current credentials. Both paths shed privileges before any network I/O.
func serviceEntry() {
	storageCode = "BOOT_ID"
	if os.Geteuid() == 0 {
		if len(os.Args) == 2 {
			switch os.Args[1] {
			case "start-nas-managed-new", "start-nas-managed":
				managedStorage = true
				managedEnrollment = os.Args[1] == "start-nas-managed-new"
				os.Args[1] = "start-storage"
			case "probe-nas-managed":
				managedStorage = true
				os.Args[1] = "probe"
			}
		}
		require(len(os.Args) == 2 && (os.Args[1] == "start-storage" || os.Args[1] == "probe"))
		require(os.Getegid() == 0 && exactPrivileges(startupCaps))
		// The image is built without cgo. Apply changes to every runtime thread;
		// a platform without AllThreadsSyscall must fail closed. Dropping the
		// bounding bits does not remove capabilities already in the effective set.
		storageCode = "BOOT_CAP"
		for _, bit := range []uintptr{unix.CAP_CHOWN, unix.CAP_SETUID, unix.CAP_SETGID, unix.CAP_SETPCAP} {
			_, _, err := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_CAPBSET_DROP, bit, 0, 0, 0, 0)
			require(err == 0)
		}
		next := "unprivileged-probe"
		if managedStorage {
			managedMounts()
			next = "unprivileged-managed-probe"
		}
		if os.Args[1] == "start-storage" {
			next = "unprivileged-storage"
			nested, fresh := isolatedPair()
			storageCode = "PAIR_PREPARE"
			if nested {
				next = "unprivileged-isolated"
				if fresh {
					next = "unprivileged-isolated-fresh"
				}
				if managedStorage {
					require(fresh == managedEnrollment)
					next = "unprivileged-managed"
					if fresh {
						next = "unprivileged-managed-new"
					}
				}
			} else if prepareStorage() {
				next = "unprivileged-fresh"
			}
		}
		storageCode = "BOOT_DROP"
		must(syscall.Setgroups(nil))
		must(syscall.Setresgid(1000, 1000, 1000))
		must(syscall.Setresuid(1000, 1000, 1000))
		// Replace PID 1 in place. Only the calling thread survives exec, with
		// no supervisor left to forward signals or retain a privileged identity.
		must(syscall.Exec("/layolink", []string{"/layolink", next}, os.Environ()))
		panic("exec returned")
	}
	require(os.Getuid() != 0)
	if len(os.Args) != 2 {
		return
	}
	switch os.Args[1] {
	case "unprivileged-managed-new":
		managedStorage, managedEnrollment = true, true
		os.Args[1] = "unprivileged-isolated-fresh"
	case "unprivileged-managed":
		managedStorage = true
		os.Args[1] = "unprivileged-isolated"
	case "unprivileged-managed-probe":
		managedStorage = true
		os.Args[1] = "unprivileged-probe"
	}
	switch os.Args[1] {
	case "unprivileged-probe", "unprivileged-fresh", "unprivileged-storage", "unprivileged-isolated", "unprivileged-isolated-fresh":
		storageCode = "BOOT_VERIFY"
		status, err := os.ReadFile("/proc/thread-self/status")
		must(err)
		require(serviceIdentity(string(status)))
		if managedStorage {
			managedMounts()
		}
		if os.Args[1] == "unprivileged-probe" {
			if managedStorage {
				verifyOuter(0)
				verifyOuter(1)
				storageSub = isolatedDir
			} else if _, e := os.Lstat("/private/" + isolatedDir); e == nil {
				verifyOuter(1)
				storageSub = isolatedDir
			} else {
				require(os.IsNotExist(e))
			}
			os.Args[1] = "probe"
			return
		}
		if strings.HasPrefix(os.Args[1], "unprivileged-isolated") {
			storageSub = isolatedDir
			newIsolated = os.Args[1] == "unprivileged-isolated-fresh"
		}
		if os.Args[1] == "unprivileged-fresh" || newIsolated {
			storageChild(true)
		}
		os.Args[1] = "serve-storage"
	}
}

func serviceIdentity(status string) bool {
	expected := map[string]string{
		"Uid": "1000 1000 1000 1000", "Gid": "1000 1000 1000 1000", "Groups": "", "NoNewPrivs": "1",
		"CapInh": "0000000000000000", "CapAmb": "0000000000000000", "CapEff": "0000000000000000",
		"CapPrm": "0000000000000000", "CapBnd": "0000000000000000",
	}
	for line := range strings.SplitSeq(status, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if want, found := expected[key]; ok && found {
			if strings.Join(strings.Fields(value), " ") != want {
				return false
			}
			delete(expected, key)
		}
	}
	return len(expected) == 0
}
