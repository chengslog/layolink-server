package main

import (
	"strings"

	"golang.org/x/sys/unix"
)

// Snapshot only metadata. Never read private records from a probe, and never
// use a successful Ping of an already-open SQLite handle as proof of pairing.
// A rename away and back can change ctime without changing the original inode.
type liveObject struct {
	dev, ino        uint64
	size, sec, nsec int64
}

type livePair struct {
	outer, child, marker                   [2]liveObject
	vault, master, binding, peer, database liveObject
}

// Only initialized during synchronous bootstrap. Runtime HTTP health callbacks
// retain their own immutable identities and never write startup diagnostics.
var activePairTag string

func objectAt(fd int, name string, directory, frozen bool) (liveObject, bool) {
	var st unix.Stat_t
	if unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Uid != 1000 || st.Gid != 1000 {
		return liveObject{}, false
	}
	if directory {
		if st.Mode != unix.S_IFDIR|0700 {
			return liveObject{}, false
		}
	} else if st.Mode != unix.S_IFREG|0600 || st.Nlink != 1 || st.Size <= 0 {
		return liveObject{}, false
	}
	obj := liveObject{dev: uint64(st.Dev), ino: st.Ino}
	if frozen {
		obj.size, obj.sec, obj.nsec = st.Size, int64(st.Mtim.Sec), int64(st.Mtim.Nsec)
	}
	return obj, true
}

func currentPair(tag string) (p livePair, valid bool) {
	if !strings.HasPrefix(tag, pairedPrefix) || !pairName.MatchString(tag) {
		return p, false
	}
	const flags = unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW
	for i, root := range storagePaths {
		parent, e := unix.Open(root, flags, 0)
		if e != nil {
			return p, false
		}
		defer unix.Close(parent)
		var s unix.Stat_t
		if unix.Fstat(parent, &s) != nil || s.Uid != 0 || s.Gid != 0 || s.Mode != unix.S_IFDIR|0755 {
			return p, false
		}
		p.outer[i] = liveObject{dev: uint64(s.Dev), ino: s.Ino}
		child, e := unix.Openat(parent, isolatedDir, flags, 0)
		if e != nil {
			return p, false
		}
		defer unix.Close(child)
		if p.child[i], valid = objectAt(child, ".", true, false); !valid {
			return p, false
		}
		if p.marker[i], valid = objectAt(child, tag, true, true); !valid {
			return p, false
		}
		if i == 0 {
			// The database is live, so its size and mtime are expected to change.
			if p.database, valid = objectAt(child, "sync.db", false, false); !valid {
				return p, false
			}
			if p.peer, valid = objectAt(child, ".layolink-volume", false, true); !valid || p.peer.size != 32 {
				return p, false
			}
			continue
		}
		vault, e := unix.Openat(child, "layolink", flags, 0)
		if e != nil {
			return p, false
		}
		defer unix.Close(vault)
		if p.vault, valid = objectAt(vault, ".", true, false); !valid {
			return p, false
		}
		if p.master, valid = objectAt(vault, "master", false, true); !valid || p.master.size != 32 {
			return p, false
		}
		if p.binding, valid = objectAt(vault, "volumes", false, true); !valid {
			return p, false
		}
		if _, valid = objectAt(vault, "console", false, false); !valid {
			return p, false
		}
		// The administrator record legitimately changes during claim/reset.
		if _, valid = objectAt(vault, "admin", false, false); !valid {
			var st unix.Stat_t
			if unix.Fstatat(vault, "admin", &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
				return p, false
			}
			if _, valid = objectAt(vault, "claim-pending", false, false); !valid {
				return p, false
			}
		}
	}
	return p, true
}

func managedHealthCheck() func() bool {
	storageCode = "PAIR_LIVE"
	tag := activePairTag
	expected, ok := currentPair(tag)
	require(ok)
	for i, side := range serviceView.Sides {
		require(expected.outer[i].ino == side.Root.Inode && expected.outer[i].dev == side.Root.Device)
		require(expected.child[i].ino == side.Child.Inode && expected.child[i].dev == side.Child.Device)
	}
	storageCode = ""
	return func() bool {
		now, ok := currentPair(tag)
		return ok && now == expected
	}
}
