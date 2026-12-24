package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

type backupReceipt struct {
	Name   string
	At     time.Time
	Size   int64
	SHA256 string
}

var backupName = regexp.MustCompile("^layolink-[0-9]{8}-[0-9]{6}-[0-9a-f]{16}[.]db[.]age$")

// Never create a fallback folder in the container or expose the live volumes.
// Only the administrator's optional bind mount is a destination.
func (b *backupScheduler) mounted() bool {
	info, err := os.Lstat(b.dir)
	if err != nil || !info.IsDir() {
		return false
	}
	for _, protected := range []string{filepath.Dir(b.s.path), filepath.Dir(b.v.dir), b.v.dir} {
		if d, e := os.Stat(protected); e == nil && os.SameFile(info, d) {
			return false
		}
	}
	return true
}

func (b *backupScheduler) checkDestination() {
	check(b.mounted(), 422, "schedule_folder")
	root, err := os.OpenRoot(b.dir)
	check(err == nil, 422, "schedule_write")
	defer root.Close()
	probe := ".layolink-check-" + secret(12)
	f, err := root.OpenFile(probe, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	check(err == nil, 422, "schedule_write")
	closeErr := f.Close()
	removeErr := root.Remove(probe)
	check(closeErr == nil && removeErr == nil, 422, "schedule_write")
}

type backupReader struct {
	ctx context.Context
	io.Reader
}

func (r backupReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

func syncBackupDir(root *os.Root) error {
	if !strictMode {
		return nil
	}
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// The cleartext SQLite snapshot and the restore check stay on the private
// volume. Only ciphertext is streamed to a temporary file on the bind mount.
// A second read through the real restore decoder checks the entire envelope
// and database before making a .db.age name visible on that same filesystem.
func (b *backupScheduler) snapshot(ctx context.Context, pass string) (receipt backupReceipt, issue string) {
	stage := "schedule_folder"
	defer func() {
		if e := recover(); e != nil {
			issue = stage
			if p, ok := e.(problem); ok && p.data["error"] == "backup_size" {
				issue = "backup_size"
			}
		}
	}()
	require(b.mounted())
	root, err := os.OpenRoot(b.dir)
	must(err)
	defer root.Close()
	stage = "schedule_write"
	temp := ".layolink-" + secret(12) + ".partial"
	f, err := root.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	must(err)
	defer root.Remove(temp)
	defer f.Close()

	stage = "schedule_snapshot"
	// Use an independent read transaction. VACUUM INTO must not occupy the
	// sole connection used by sync clients while copying a large WAL database.
	path, err := filepath.Abs(b.s.path)
	must(err)
	st, err := os.Lstat(path)
	must(err)
	require(st.Mode().IsRegular() && st.Size() > 0)
	if filepath.VolumeName(path) != "" {
		// A Windows drive belongs in the path, not the URI authority.
		path = "/" + path
	}
	uri := url.URL{Scheme: "file", Path: filepath.ToSlash(path), RawQuery: "mode=ro&_pragma=busy_timeout(5000)&_pragma=trusted_schema(OFF)"}
	db, err := sql.Open("sqlite", uri.String())
	must(err)
	defer db.Close()
	source := store{DB: db}
	source.encryptedSnapshotContext(ctx, b.v.dir, pass, f)
	stage = "schedule_write"
	must(f.Sync())
	_, err = f.Seek(0, io.SeekStart)
	must(err)
	stage = "schedule_verify"
	sum := sha256.New()
	tmp, clean := workspace(b.v.dir)
	defer clean()
	decryptSnapshot(io.TeeReader(backupReader{ctx, f}, sum), pass, filepath.Join(tmp, "check.db"))
	info, err := f.Stat()
	must(err)
	must(f.Close())
	must(ctx.Err())
	disk, err := root.Lstat(temp)
	must(err)
	require(disk.Mode().IsRegular() && os.SameFile(disk, info) && disk.Size() == info.Size())
	stage = "schedule_write"
	stamp := b.now()
	name := "layolink-" + stamp.In(backupZone).Format("20060102-150405") + "-" + secret(8) + ".db.age"
	_, err = root.Lstat(name)
	require(errors.Is(err, os.ErrNotExist))
	must(root.Rename(temp, name))
	must(syncBackupDir(root))
	return backupReceipt{Name: name, At: stamp, Size: info.Size(), SHA256: hex.EncodeToString(sum.Sum(nil))}, ""
}

// Match both the original name and the digest in the encrypted private
// journal. Never scan the directory for things to delete. An edited file,
// symlink or manually copied export is not an owned backup.
func expireBackup(ctx context.Context, root *os.Root, f backupReceipt) error {
	if !backupName.MatchString(f.Name) {
		return os.ErrInvalid
	}
	info, err := root.Lstat(f.Name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() != f.Size {
		return os.ErrInvalid
	}
	r, err := root.Open(f.Name)
	if err != nil {
		return err
	}
	defer r.Close()
	opened, err := r.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return os.ErrInvalid
	}
	sum := sha256.New()
	n, err := io.Copy(sum, backupReader{ctx, io.LimitReader(r, f.Size+1)})
	if err != nil {
		return err
	}
	digest, err := hex.DecodeString(f.SHA256)
	if err != nil || n != f.Size || !bytes.Equal(digest, sum.Sum(nil)) {
		return os.ErrInvalid
	}
	if err = r.Close(); err != nil {
		return err
	}
	current, err := root.Lstat(f.Name)
	if err != nil || !os.SameFile(current, info) || !current.ModTime().Equal(info.ModTime()) {
		return os.ErrInvalid
	}
	return root.Remove(f.Name)
}

func (b *backupScheduler) prune(ctx context.Context, files []backupReceipt, keep int) ([]backupReceipt, string) {
	if !b.mounted() {
		return files, "schedule_cleanup"
	}
	root, err := os.OpenRoot(b.dir)
	if err != nil {
		return files, "schedule_cleanup"
	}
	defer root.Close()
	var remaining []backupReceipt
	issue := ""
	for _, old := range files[:len(files)-keep] {
		if err := expireBackup(ctx, root, old); err != nil {
			issue = "schedule_cleanup"
			if !errors.Is(err, os.ErrInvalid) {
				remaining = append(remaining, old)
			}
		}
	}
	if syncBackupDir(root) != nil {
		issue = "schedule_cleanup"
	}
	return append(remaining, files[len(files)-keep:]...), issue
}
