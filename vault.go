package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"golang.org/x/crypto/argon2"
	"os"
	"path/filepath"
)

func atomicFile(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = checkManagedOutput(f); err == nil {
		if _, err = f.Write(b); err == nil {
			err = f.Sync()
		}
	}
	if err == nil {
		err = checkManagedOutput(f)
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return durableRename(f.Name(), path)
}

// Flush the directory entry as well as the file contents. The durable
// settings, challenge journal and paired volume ID must survive a power cut.
func durableRename(src, dst string) error {
	if err := os.Rename(src, dst); err != nil || !strictMode {
		return err
	}
	dir, err := os.Open(filepath.Dir(dst))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
func derive(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 3, 64*1024, 2, 32)
}
func aead(key []byte) cipher.AEAD {
	b, e := aes.NewCipher(key)
	must(e)
	g, e := cipher.NewGCMWithRandomNonce(b)
	must(e)
	return g
}

type vault struct {
	dir     string
	box     cipher.AEAD
	routes  routeStorage // managed parent only
	journal routeJournal // one managed virtual host only
}

// The database and the console keys live on different named volumes. Do not
// create a second, apparently empty installation when just one disappeared.
type volumeBinding struct {
	ID       string
	Migrated bool
	Ready    bool
}

func (v vault) bind(data string, migrate bool) volumeBinding {
	return v.bindChecked(data, migrate, false)
}

func (v vault) bindChecked(data string, migrate, requireReady bool) volumeBinding {
	path := filepath.Join(data, ".layolink-volume")
	id, err := bootstrapRead(path)
	info, statErr := os.Lstat(filepath.Join(data, "sync.db"))
	missing := errors.Is(statErr, os.ErrNotExist)
	require(missing || statErr == nil && info.Mode().IsRegular() && info.Size() > 0)
	var link volumeBinding
	if v.exists("volumes") {
		must(v.load("volumes", &link))
		require(!requireReady || link.Ready && !missing)
		require(len(link.ID) == 32 && (!link.Ready || !missing) && (!migrate || link.Migrated))
		if !link.Ready && missing && errors.Is(err, os.ErrNotExist) {
			must(atomicFile(path, []byte(link.ID)))
		} else {
			must(err)
			require(same(link.ID, string(id)))
		}
		return link
	}
	require(!requireReady && missing && errors.Is(err, os.ErrNotExist) && !v.exists("admin"))
	link = volumeBinding{ID: secret(16), Migrated: migrate}
	must(v.save("volumes", link))
	must(atomicFile(path, []byte(link.ID)))
	return link
}

func privateDir(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&0007 != 0 && strictMode {
		return errors.New("unsafe directory")
	}
	return nil
}
func newVault(dir string) vault { return openVault(dir, storeDefault) }

func openVault(dir string, mode storeOpenMode) vault {
	require(mode == storeDefault || mode == storeEnrolling || mode == storeReopening)
	if mode == storeDefault {
		must(privateDir(dir))
	} else {
		info, err := os.Lstat(dir)
		must(err)
		require(info.IsDir() && (!strictMode || info.Mode().Perm() == 0700))
	}
	path := filepath.Join(dir, "master")
	info, err := os.Lstat(path)
	if mode == storeEnrolling {
		// The managed enrollment has just made this directory exclusively.
		// A pre-existing key would contradict the verified blank layout.
		require(errors.Is(err, os.ErrNotExist))
	}
	if errors.Is(err, os.ErrNotExist) {
		require(mode != storeReopening)
		entries, e := os.ReadDir(dir)
		must(e)
		if len(entries) != 0 {
			panic("missing key")
		}
		key := make([]byte, 32)
		_, err = rand.Read(key)
		must(err)
		must(atomicFile(path, key))
		info, err = os.Lstat(path)
	}
	must(err)
	require(info.Mode().IsRegular() && info.Size() == 32 && (!strictMode || info.Mode().Perm()&0077 == 0))
	key, err := bootstrapRead(path)
	must(err)
	v := vault{dir: dir, box: aead(key)}
	if managedStorage {
		v.routes = openRouteStorage(v, mode)
	}
	return v
}
func (v vault) save(name string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	sealed := v.box.Seal(nil, nil, raw, []byte(name))
	if v.journal != nil {
		return v.journal.write(name, sealed)
	}
	if name == serviceFile && v.routes != nil {
		return v.routes.writeBook(sealed)
	}
	return atomicFile(filepath.Join(v.dir, name), sealed)
}
func (v vault) load(name string, value any) error {
	var data []byte
	var err error
	if v.journal != nil {
		data, err = v.journal.read(name)
	} else if name == serviceFile && v.routes != nil {
		data, err = v.routes.readBook()
	} else {
		data, err = bootstrapRead(filepath.Join(v.dir, name))
	}
	if err != nil {
		return err
	}
	b, err := v.box.Open(nil, nil, data, []byte(name))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, value)
}
func (v vault) exists(name string) bool {
	if v.journal != nil {
		list, err := v.journal.names()
		must(err)
		for _, n := range list {
			if n == name {
				return true
			}
		}
		return false
	}
	_, err := os.Stat(filepath.Join(v.dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	must(err)
	return true
}
