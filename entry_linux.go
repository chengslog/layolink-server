package main

import (
	"os"
	"strconv"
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
		var handoff *os.File
		if managedStorage {
			storageCode = "NAS_CONFIG"
			verifyManagedConfig()
			mode := phaseHealth
			next = "unprivileged-managed-probe"
			if os.Args[1] == "start-storage" {
				mode = phaseReopen
				next = "unprivileged-managed"
				if managedEnrollment {
					mode = phaseNew
					next = "unprivileged-managed-new"
				}
			}
			handoff = prepareManaged(mode)
			defer handoff.Close()
		} else if os.Args[1] == "start-storage" {
			next = "unprivileged-storage"
			nested, fresh := isolatedPair()
			storageCode = "PAIR_PREPARE"
			if nested {
				next = "unprivileged-isolated"
				if fresh {
					next = "unprivileged-isolated-fresh"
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
		args := []string{"/layolink", next}
		if handoff != nil {
			fd := handoff.Fd()
			require(fd >= 3)
			_, err := unix.FcntlInt(fd, unix.F_SETFD, 0)
			must(err)
			args = append(args, strconv.Itoa(int(fd)))
		}
		must(syscall.Exec("/layolink", args, os.Environ()))
		panic("exec returned")
	}
	require(os.Getuid() != 0)
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case "unprivileged-managed-output":
			verifyDroppedIdentity()
			managedStorage = true
			os.Exit(probeManagedOutput(3))
		case "unprivileged-managed-check-new", "unprivileged-managed-check-existing":
			verifyDroppedIdentity()
			managedStorage = true
			managedEnrollment = os.Args[1] == "unprivileged-managed-check-new"
			verifyOutputPair(3)
			os.Exit(0)
		}
	}
	if len(os.Args) == 2 && os.Args[1] == "unprivileged-managed-residue" {
		verifyDroppedIdentity()
		if emptyResidue(3) {
			os.Exit(0)
		}
		os.Exit(residueHasContent)
	}
	if len(os.Args) > 1 && strings.HasPrefix(os.Args[1], "unprivileged-managed") {
		storageCode = "NAS_HANDOFF"
		require(len(os.Args) == 3)
		fd, e := strconv.Atoi(os.Args[2])
		must(e)
		mode, ok := map[string]phaseMode{
			"unprivileged-managed-preview": phasePreview,
			"unprivileged-managed-new":     phaseNew,
			"unprivileged-managed":         phaseReopen,
			"unprivileged-managed-probe":   phaseHealth,
		}[os.Args[1]]
		require(ok)
		verifyDroppedIdentity()
		managedStorage, managedEnrollment = true, mode == phaseNew
		acceptManaged(mode, fd)
		os.Args = os.Args[:2]
		if mode == phaseHealth {
			probeCertificate = managedCertificate()
			os.Args[1] = "probe"
			return
		}
		newIsolated = managedEnrollment
		if newIsolated {
			storageChild(true)
		}
		os.Args[1] = "serve-storage"
		return
	}
	if len(os.Args) != 2 {
		return
	}
	switch os.Args[1] {
	case "unprivileged-probe", "unprivileged-fresh", "unprivileged-storage", "unprivileged-isolated", "unprivileged-isolated-fresh":
		verifyDroppedIdentity()
		if os.Args[1] == "unprivileged-probe" {
			if _, e := os.Lstat("/private/" + isolatedDir); e == nil {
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

func verifyDroppedIdentity() {
	storageCode = "BOOT_VERIFY"
	status, err := os.ReadFile("/proc/thread-self/status")
	must(err)
	require(serviceIdentity(string(status)))
}

func verifyManagedConfig() {
	p, e := strconv.Atoi(env("ADMIN_PORT", "18444"))
	require(e == nil && p > 1024 && p < 65536 && p != 8443 && lanIPv4(os.Getenv("ADMIN_IP")))
	require(env("DATA_DIR", "/data") == "/data" && env("PRIVATE_DIR", "/private") == "/private" && os.Getenv("IMPORT_LEGACY") == "")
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
