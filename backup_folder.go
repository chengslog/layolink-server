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
	"syscall"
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
	return b.destination() == nil
}

func (b *backupScheduler) destination() error {
	info, err := os.Lstat(b.dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return os.ErrInvalid
	}
	for _, protected := range []string{filepath.Dir(b.s.path), filepath.Dir(b.v.dir), b.v.dir} {
		if d, e := os.Stat(protected); e == nil && os.SameFile(info, d) {
			return os.ErrInvalid
		}
	}
	return nil
}

// Only fixed identifiers cross the API and vault boundaries. Never forward
// error strings: PathError and LinkError may contain sensitive filenames.
type backupFailure struct {
	Step   string `json:"step"`
	Reason string `json:"reason"`
}

func backupCause(step string, err error) *backupFailure {
	reason := "unknown"
	switch {
	case errors.Is(err, syscall.EROFS):
		reason = "readonly"
	case errors.Is(err, syscall.EDQUOT):
		reason = "quota"
	case errors.Is(err, syscall.ENOSPC):
		reason = "space"
	case errors.Is(err, os.ErrPermission), errors.Is(err, syscall.EPERM), errors.Is(err, syscall.EACCES):
		reason = "denied"
	case errors.Is(err, syscall.EOPNOTSUPP), errors.Is(err, syscall.ENOTSUP), errors.Is(err, syscall.ENOSYS), errors.Is(err, errors.ErrUnsupported):
		reason = "unsupported"
	}
	return &backupFailure{Step: step, Reason: reason}
}

// Missing and unsafe destinations keep the existing mount guidance.
func folderFailure(err error) *backupFailure {
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrInvalid) {
		return nil
	}
	return backupCause("folder", err)
}

func checkProbe(step string, err error) {
	if err != nil {
		check(false, 422, "schedule_write", M{"failure": backupCause(step, err)})
	}
}

func (b *backupScheduler) checkDestination() {
	if err := b.destination(); err != nil {
		if failure := folderFailure(err); failure != nil {
			check(false, 422, "schedule_folder", M{"failure": failure})
		}
		check(false, 422, "schedule_folder")
	}
	root, err := os.OpenRoot(b.dir)
	checkProbe("open", err)
	defer root.Close()
	probe := ".layolink-check-" + secret(12)
	f, err := root.OpenFile(probe, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	checkProbe("probe_create", err)
	closeErr := f.Close()
	removeErr := root.Remove(probe)
	checkProbe("probe_close", closeErr)
	checkProbe("probe_remove", removeErr)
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

// Observe the existing ciphertext stream so destination failures are
// distinguishable from preparing the SQLite snapshot in the private volume.
type backupWriter struct {
	dst io.Writer
	err error
}

func (w *backupWriter) Write(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	if err != nil {
		w.err = err
	}
	return n, err
}

// The cleartext SQLite snapshot and the restore check stay on the private
// volume. Only ciphertext is streamed to a temporary file on the bind mount.
// A second read through the real restore decoder checks the entire envelope
// and database before making a .db.age name visible on that same filesystem.
func (b *backupScheduler) snapshot(ctx context.Context, pass string) (receipt backupReceipt, issue string, failure *backupFailure) {
	stage, step := "schedule_folder", "folder"
	var out backupWriter
	defer func() {
		if e := recover(); e != nil {
			issue = stage
			if p, ok := e.(problem); ok && p.data["error"] == "backup_size" {
				issue = "backup_size"
				return
			}
			err, _ := e.(error)
			if out.err != nil {
				step, err = "write", out.err
			}
			failure = backupCause(step, err)
		}
	}()
	if err := b.destination(); err != nil {
		return receipt, stage, folderFailure(err)
	}
	step = "open"
	root, err := os.OpenRoot(b.dir)
	must(err)
	defer root.Close()
	stage = "schedule_write"
	temp := ".layolink-" + secret(12) + ".partial"
	step = "create"
	f, err := root.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	must(err)
	defer root.Remove(temp)
	defer f.Close()

	stage = "schedule_snapshot"
	step = "snapshot"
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
	out.dst = f
	source.encryptedSnapshotContext(ctx, b.v.dir, pass, &out)
	stage = "schedule_write"
	step = "sync"
	must(f.Sync())
	step = "seek"
	_, err = f.Seek(0, io.SeekStart)
	must(err)
	stage = "schedule_verify"
	step = "verify"
	sum := sha256.New()
	tmp, clean := workspace(b.v.dir)
	defer clean()
	decodeSnapshot(io.TeeReader(backupReader{ctx, f}, sum), pass, filepath.Join(tmp, "check.db"), must)
	step = "stat"
	info, err := f.Stat()
	must(err)
	step = "close"
	must(f.Close())
	must(ctx.Err())
	step = "check"
	disk, err := root.Lstat(temp)
	must(err)
	require(disk.Mode().IsRegular() && os.SameFile(disk, info) && disk.Size() == info.Size())
	stage = "schedule_write"
	stamp := b.now()
	name := "layolink-" + stamp.In(backupZone).Format("20060102-150405") + "-" + secret(8) + ".db.age"
	step = "target"
	_, err = root.Lstat(name)
	require(errors.Is(err, os.ErrNotExist))
	step = "rename"
	must(root.Rename(temp, name))
	step = "sync_dir"
	must(syncBackupDir(root))
	return backupReceipt{Name: name, At: stamp, Size: info.Size(), SHA256: hex.EncodeToString(sum.Sum(nil))}, "", nil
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

func (b *backupScheduler) prune(ctx context.Context, files []backupReceipt, keep int) ([]backupReceipt, string, *backupFailure) {
	if err := b.destination(); err != nil {
		return files, "schedule_cleanup", backupCause("cleanup", err)
	}
	root, err := os.OpenRoot(b.dir)
	if err != nil {
		return files, "schedule_cleanup", backupCause("open", err)
	}
	defer root.Close()
	var remaining []backupReceipt
	var failure *backupFailure
	for _, old := range files[:len(files)-keep] {
		if err := expireBackup(ctx, root, old); err != nil {
			if failure == nil {
				failure = backupCause("cleanup", err)
			}
			if !errors.Is(err, os.ErrInvalid) {
				remaining = append(remaining, old)
			}
		}
	}
	if err := syncBackupDir(root); err != nil && failure == nil {
		failure = backupCause("sync_dir", err)
	}
	remaining = append(remaining, files[len(files)-keep:]...)
	if failure != nil {
		return remaining, "schedule_cleanup", failure
	}
	return remaining, "", nil
}
