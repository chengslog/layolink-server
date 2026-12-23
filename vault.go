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
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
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
	dir string
	box cipher.AEAD
}

// The database and the console keys live on different named volumes. Do not
// create a second, apparently empty installation when just one disappeared.
type volumeBinding struct {
	ID       string
	Migrated bool
	Ready    bool
}

func (v vault) bind(data string, migrate bool) volumeBinding {
	path := filepath.Join(data, ".layolink-volume")
	id, err := os.ReadFile(path)
	info, statErr := os.Lstat(filepath.Join(data, "sync.db"))
	missing := errors.Is(statErr, os.ErrNotExist)
	require(missing || statErr == nil && info.Mode().IsRegular() && info.Size() > 0)
	var link volumeBinding
	if v.exists("volumes") {
		must(v.load("volumes", &link))
		require(len(link.ID) == 32 && (!link.Ready || !missing) && (!migrate || link.Migrated))
		if !link.Ready && missing && errors.Is(err, os.ErrNotExist) {
			must(atomicFile(path, []byte(link.ID)))
		} else {
			must(err)
			require(same(link.ID, string(id)))
		}
		return link
	}
	require(missing && errors.Is(err, os.ErrNotExist) && !v.exists("admin"))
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
func newVault(dir string) vault {
	must(privateDir(dir))
	path := filepath.Join(dir, "master")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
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
	key, err := os.ReadFile(path)
	must(err)
	return vault{dir, aead(key)}
}
func (v vault) save(name string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return atomicFile(filepath.Join(v.dir, name), v.box.Seal(nil, nil, raw, []byte(name)))
}
func (v vault) load(name string, value any) error {
	data, err := os.ReadFile(filepath.Join(v.dir, name))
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
	_, err := os.Stat(filepath.Join(v.dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	must(err)
	return true
}
