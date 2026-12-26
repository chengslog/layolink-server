package main

import (
	"crypto/cipher"
	"io"
	"os"
	"path"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// This is deliberately not a recursive walk. Only a direct child of the
// private vault may be a route directory. Its members are regular files.
// secureNode also commits each object to the normal bootstrap inventory.
func managedVaultTree(home string) {
	entries, err := storageEntries(home)
	must(err)
	for _, e := range entries {
		storageCode = "B_TREE"
		p := path.Join(home, e.Name())
		if !e.IsDir() {
			require(!strings.HasPrefix(e.Name(), "service-"))
			secureNode(p, false)
			continue
		}
		require(routeDirectoryName.MatchString(e.Name()))
		storageCode = "B_ROUTE_NODE"
		secureNode(p, true)
		records, err := storageEntries(p)
		must(err)
		for _, entry := range records {
			storageCode = "B_ROUTE_NAME"
			require(!entry.IsDir() && routeRecord(entry.Name()))
			storageCode = "B_ROUTE_NODE"
			secureNode(path.Join(p, entry.Name()), false)
		}
		secureNode(p, true)
	}
}

// Keep an independent, live receipt for each route, including disabled
// and removed ones. Reads, renewal, cleanup and health serialize only
// local journal I/O. No network operation is performed under this lock.
type routeSet struct {
	mu   sync.Mutex
	home phaseObject
	book phaseObject
	box  cipher.AEAD
	dirs map[string]*managedJournal
}

type managedJournal struct {
	set   *routeSet
	name  string
	dir   phaseObject
	files map[string]phaseObject
}

func openRouteStorage(v vault, mode storeOpenMode) routeStorage {
	previous := storageCode
	storageCode = "B_ROUTE_STORE"
	require(v.dir == path.Join(workRoots()[1], "layolink"))
	roots := &routeSet{box: v.box, dirs: make(map[string]*managedJournal)}
	if mode == storeReopening {
		inventory := bootstrapInventory.previous
		roots.home = inventory[v.dir]
		require(roots.home.Node.Inode != 0)
		for p, node := range inventory {
			if path.Dir(p) == v.dir && routeDirectoryName.MatchString(path.Base(p)) {
				name := path.Base(p)
				roots.dirs[name] = &managedJournal{set: roots, name: name, dir: node, files: make(map[string]phaseObject)}
			}
		}
		for p, obj := range inventory {
			parent := path.Dir(p)
			if path.Dir(parent) != v.dir {
				continue
			}
			storageCode = "B_ROUTE_RECORD"
			r := roots.dirs[path.Base(parent)]
			require(r != nil && obj.Size <= maxRouteRecord)
			b, e := bootstrapRead(p)
			must(e)
			require(validRouteRecord(v.box, r.name, path.Base(p), b))
			r.files[path.Base(p)] = obj
		}
		storageCode = "B_ROUTE_RECORD"
		hasRecords := false
		for _, j := range roots.dirs {
			_, previous := j.files["previous"]
			_, current := j.files["current"]
			require(!previous || current)
			hasRecords = hasRecords || len(j.files) != 0
		}
		// Restore must never auto-create a missing directory. A rule can
		// legitimately precede its first certificate. A removed rule can
		// leave a complete or empty journal; never delete it or use it as
		// authorization to serve a host.
		storageCode = "B_ROUTE_BOOK"
		if !v.exists(serviceFile) {
			require(!hasRecords)
		} else {
			var book forwardBook
			known, ok := inventory[path.Join(v.dir, serviceFile)]
			require(ok && known.Size <= maxRouteRecord)
			roots.book = known
			must(v.load(serviceFile, &book))
			require(book.Revision != "" && len(book.Rules) <= maxForwards)
			seen := map[string]bool{}
			for _, spec := range book.Rules {
				require(validHost(spec.Domain) && !seen[spec.Domain])
				seen[spec.Domain] = true
				storageCode = "B_ROUTE_MISSING"
				require(roots.dirs[serviceDirectory(spec.Domain)] != nil)
				storageCode = "B_ROUTE_BOOK"
			}
		}
	} else {
		require(mode == storeEnrolling)
		dir := managedOpen(v.dir, true)
		defer dir.Close()
		roots.home = routeDir(int(dir.Fd()))
	}
	storageCode = "B_ROUTE_CHANGED"
	require(roots.healthy())
	storageCode = previous
	return roots
}

func routeDir(fd int) phaseObject {
	var st unix.Stat_t
	must(unix.Fstat(fd, &st))
	require(st.Mode == unix.S_IFDIR|0700 && st.Uid == 1000 && st.Gid == 1000)
	var stage string
	_, _, policy := aclInspection{&stage}.readACL(fd, true, false, "NODE")
	return phaseObject{Node: phaseStat(st), Size: st.Size, Policy: policy}
}

// Directory ctime and size can change on legitimate atomic saves. Pin
// identity and policy, then compare the exact member inventory instead.
func sameRouteDir(now, known phaseObject) bool {
	return now.Node.Device == known.Node.Device && now.Node.Inode == known.Node.Inode && now.Policy == known.Policy
}

const routeDirFlags = unix.O_DIRECTORY | unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW

func (s *routeSet) parent(fn func(int)) {
	side := serviceView.Sides[1]
	root, e := unix.Open(storagePaths[1], routeDirFlags, 0)
	must(e)
	defer unix.Close(root)
	var st unix.Stat_t
	must(unix.Fstat(root, &st))
	require(phaseStat(st) == side.Root)
	child, e := unix.Openat(root, isolatedDir, routeDirFlags, 0)
	must(e)
	defer unix.Close(child)
	must(unix.Fstat(child, &st))
	// A rename away and back (e.g. a restored marker) changes ctime.
	// Require the original child and its verified direct policy.
	require(innerChecked[1] && sameRouteDir(routeDir(child), phaseObject{Node: side.Child, Policy: innerPolicy[1]}))
	home, e := unix.Openat(child, "layolink", routeDirFlags, 0)
	must(e)
	defer unix.Close(home)
	id := mountID(root)
	require(id != "" && id == mountID(child) && id == mountID(home))
	verify := func() {
		confirmAt(root, isolatedDir, child, st)
		require(sameRouteDir(routeDir(home), s.home))
		obj, ok := objectAt(child, "layolink", true, false)
		require(ok && obj.dev == s.home.Node.Device && obj.ino == s.home.Node.Inode)
		if s.book.Node.Inode != 0 {
			verifyRouteFile(home, serviceFile, s.book, nil)
		} else {
			var unused unix.Stat_t
			require(unix.Fstatat(home, serviceFile, &unused, unix.AT_SYMLINK_NOFOLLOW) == unix.ENOENT)
		}
	}
	verify()
	fn(home)
	verify()
}

func routeEntries(fd int) []os.DirEntry {
	dup, e := unix.Openat(fd, ".", routeDirFlags, 0)
	must(e)
	d := os.NewFile(uintptr(dup), "journal")
	defer d.Close()
	entries, e := d.ReadDir(-1)
	must(e)
	return entries
}

func (s *routeSet) open(domain string, create bool) routeJournal {
	s.mu.Lock()
	defer s.mu.Unlock()
	require(validHost(domain))
	name := serviceDirectory(domain)
	j := s.dirs[name]
	s.parent(func(home int) {
		if j == nil {
			require(create)
			must(unix.Mkdirat(home, name, 0700))
			must(unix.Fsync(home))
			fd, e := unix.Openat(home, name, routeDirFlags, 0)
			must(e)
			defer unix.Close(fd)
			j = &managedJournal{set: s, name: name, dir: routeDir(fd), files: make(map[string]phaseObject)}
		}
		j.visit(home, nil)
	})
	s.dirs[name] = j
	return j
}

func (s *routeSet) healthy() (ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	s.parent(func(home int) {
		count := 0
		for _, e := range routeEntries(home) {
			if e.IsDir() || e.Type()&os.ModeSymlink != 0 || strings.HasPrefix(e.Name(), "service-") {
				j := s.dirs[e.Name()]
				require(j != nil && e.IsDir())
				j.visit(home, nil)
				count++
			}
		}
		require(count == len(s.dirs))
	})
	return true
}

// Always verify the directory and all current records before accessing
// bytes. Only the selected record is read. The health path reads none.
func (j *managedJournal) visit(home int, action func(int)) {
	fd, e := unix.Openat(home, j.name, routeDirFlags, 0)
	must(e)
	defer unix.Close(fd)
	id := mountID(home)
	require(id != "" && id == mountID(fd))
	verify := func() {
		require(sameRouteDir(routeDir(fd), j.dir))
		obj, ok := objectAt(home, j.name, true, false)
		require(ok && obj.dev == j.dir.Node.Device && obj.ino == j.dir.Node.Inode)
		list := routeEntries(fd)
		require(len(list) == len(j.files))
		for _, entry := range list {
			j.record(fd, entry.Name(), nil)
		}
	}
	verify()
	if action != nil {
		action(fd)
		verify()
	}
}

func (j *managedJournal) record(dir int, name string, action func(int)) {
	known, ok := j.files[name]
	require(ok && routeRecord(name))
	verifyRouteFile(dir, name, known, action)
}

func verifyRouteFile(dir int, name string, known phaseObject, action func(int)) {
	var st unix.Stat_t
	must(unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW))
	require(st.Mode == unix.S_IFREG|0600 && st.Nlink == 1 && phaseStat(st) == known.Node && st.Size == known.Size)
	fd, e := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	must(e)
	defer unix.Close(fd)
	id := mountID(dir)
	require(id != "" && id == mountID(fd))
	require(managedOutputAt(dir, name, fd) == known)
	if action != nil {
		action(fd)
		require(managedOutputAt(dir, name, fd) == known)
	}
}

func (s *routeSet) access(action func(int)) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() {
		if recover() != nil {
			err = unix.EACCES
		}
	}()
	s.parent(action)
	return nil
}

func routeRead(fd int, size int64) []byte {
	require(size > 0 && size <= maxRouteRecord)
	data := make([]byte, size)
	n, e := unix.Pread(fd, data, 0)
	must(e)
	require(n == len(data))
	return data
}

func (s *routeSet) readBook() (data []byte, err error) {
	err = s.access(func(home int) {
		verifyRouteFile(home, serviceFile, s.book, func(fd int) {
			data = routeRead(fd, s.book.Size)
		})
	})
	return
}

func (s *routeSet) writeBook(data []byte) error {
	return s.access(func(home int) {
		s.book = publishRouteFile(home, s.home, serviceFile, data, s.book)
	})
}

func (j *managedJournal) access(action func(int)) error {
	return j.set.access(func(home int) { j.visit(home, action) })
}

func (j *managedJournal) names() (list []string, err error) {
	err = j.access(func(int) {
		for name := range j.files {
			list = append(list, name)
		}
	})
	return
}

func (j *managedJournal) read(name string) (data []byte, err error) {
	err = j.access(func(dir int) {
		j.record(dir, name, func(fd int) {
			b := routeRead(fd, j.files[name].Size)
			require(validRouteRecord(j.set.box, j.name, name, b))
			data = b
		})
	})
	return
}

func (j *managedJournal) write(name string, data []byte) error {
	return j.access(func(dir int) {
		require(validRouteRecord(j.set.box, j.name, name, data))
		j.files[name] = publishRouteFile(dir, j.dir, name, data, j.files[name])
	})
}

// Publish only to the checked directory and the revalidated destination.
// New names (including first issuance) use no-replace. Keep the temporary
// descriptor open through fsync, rename and final direct-access checks.
func publishRouteFile(dir int, parent phaseObject, name string, data []byte, original phaseObject) phaseObject {
	require(len(data) > 0 && len(data) <= maxRouteRecord)
	temp := ".new-" + secret(16)
	fd, e := unix.Openat(dir, temp, unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_RDWR, 0600)
	must(e)
	defer unix.Close(fd)
	committed := false
	defer func() {
		if !committed {
			// Remove only the still-linked staging inode created by us.
			var st unix.Stat_t
			must(unix.Fstat(fd, &st))
			confirmAt(dir, temp, fd, st)
			must(unix.Unlinkat(dir, temp, 0))
		}
	}()
	before := managedOutputAt(dir, temp, fd)
	n, e := unix.Write(fd, data)
	must(e)
	if n != len(data) {
		panic(io.ErrShortWrite)
	}
	must(unix.Fsync(fd))
	flags := uint(unix.RENAME_NOREPLACE)
	if original.Node.Inode != 0 {
		// A fresh challenge ID can never replace an outstanding journal.
		require(!pendingName(name))
		verifyRouteFile(dir, name, original, nil)
		flags = 0
	}
	require(sameRouteDir(routeDir(dir), parent))
	saved := managedOutputAt(dir, temp, fd)
	require(before.Policy == saved.Policy && saved.Size == int64(len(data)))
	must(unix.Renameat2(dir, temp, dir, name, flags))
	committed = true
	must(unix.Fsync(dir))
	after := managedOutputAt(dir, name, fd)
	require(after.Policy == saved.Policy && after.Size == saved.Size)
	return after
}

func (j *managedJournal) remove(name string) error {
	return j.access(func(dir int) {
		require(pendingName(name))
		j.record(dir, name, nil)
		must(unix.Unlinkat(dir, name, 0))
		must(unix.Fsync(dir))
		delete(j.files, name)
	})
}
