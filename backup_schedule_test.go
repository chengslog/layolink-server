package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

const scheduleSecret = "isolated backup secret 67"

func scheduleFixture(t *testing.T) (*console, *time.Time) {
	t.Helper()
	dir := t.TempDir()
	v := newVault(filepath.Join(dir, "private", "layolink"))
	s := newTestStore(t, filepath.Join(dir, "data"))
	c, _ := newConsole("192.168.1.22:18444", s, v, newCertificates(v, &activity{}), false)
	c.backups.dir = filepath.Join(dir, "backups")
	now := time.Date(2026, 12, 23, 18, 55, 0, 0, time.UTC) // 02:55 in Shanghai
	c.backups.now = func() time.Time { return now }
	return c, &now
}

func enablePlan(c *console, keep float64) {
	c.changeSchedule(M{"operation": "save", "revision": float64(c.backups.plan.Revision), "at": "03:00", "keep": keep, "pass": scheduleSecret})
}

func rebootPlan(c *console) *backupScheduler {
	b := c.backups
	c.backups = newBackupScheduler(c.s, c.v, c.log, b.dir)
	c.backups.now = b.now
	return c.backups
}

func TestScheduleSettingsAndIsolation(t *testing.T) {
	c, _ := scheduleFixture(t)
	b := c.backups
	if b.plan.Pass != "" || b.status()["mounted"] != false || b.plan.Keep != 14 || b.plan.At != "03:00" {
		t.Fatal("unsafe defaults")
	}
	b.due(t.Context())
	needProblem(t, "schedule_folder", func() { enablePlan(c, 14) })
	if _, err := os.Stat(b.dir); !os.IsNotExist(err) || c.v.exists(backupSettings) {
		t.Fatal("created a fallback or persisted an unusable plan")
	}
	folder := b.dir
	for _, dir := range []string{filepath.Dir(c.s.path), filepath.Dir(c.v.dir), c.v.dir, c.s.path} {
		b.dir = dir
		needProblem(t, "schedule_folder", func() { enablePlan(c, 14) })
	}
	b.dir = folder
	if err := os.Symlink(c.v.dir, folder); err == nil {
		needProblem(t, "schedule_folder", func() { enablePlan(c, 14) })
		must(os.Remove(folder))
	}
	must(os.Mkdir(folder, 0700))
	c.setPassword("administrator test password")
	for _, setting := range []M{{"at": "3:00", "keep": float64(3)}, {"at": "24:00", "keep": float64(3)}, {"at": "03:60", "keep": float64(3)}, {"at": "03:00", "keep": 3.2}, {"at": "03:00", "keep": float64(0)}, {"at": "03:00", "keep": float64(91)}} {
		setting["revision"] = float64(0)
		setting["operation"] = "save"
		needProblem(t, "schedule_time", func() { c.changeSchedule(setting) })
	}
	for _, bad := range []string{"short", "administrator test password"} {
		needProblem(t, "backup_pass", func() {
			c.changeSchedule(M{"operation": "save", "revision": float64(0), "at": "03:00", "keep": float64(1), "pass": bad})
		})
	}
	if !b.op.TryLock() {
		t.Fatal("op lock leaked")
	}
	needProblem(t, "schedule_busy", func() { enablePlan(c, 14) })
	b.op.Unlock()
	enablePlan(c, 14)
	needProblem(t, "schedule_stale", func() { c.changeSchedule(M{"revision": float64(0), "operation": "disable", "confirmed": true}) })
	needProblem(t, "confirm", func() { c.changeSchedule(M{"revision": float64(1), "operation": "disable"}) })
	wire := encode(c.status())
	cipher, err := os.ReadFile(filepath.Join(c.v.dir, backupSettings))
	must(err)
	if strings.Contains(wire, scheduleSecret) || strings.Contains(wire, folder) || bytes.Contains(cipher, []byte(scheduleSecret)) {
		t.Fatal("settings disclosed")
	}
	b = rebootPlan(c)
	if b.plan.Pass != scheduleSecret || !b.plan.Next.Equal(b.now()) {
		t.Fatal("first job not persisted")
	}
	c.changeSchedule(M{"operation": "disable", "confirmed": true, "revision": float64(1)})
	b = rebootPlan(c)
	b.due(t.Context())
	if b.plan.Pass != "" || !b.plan.Next.IsZero() {
		t.Fatal("secret or timer retained")
	}
	entries, err := os.ReadDir(folder)
	must(err)
	if len(entries) != 0 {
		t.Fatal("disabled schedule wrote files")
	}
	must(atomicFile(filepath.Join(c.v.dir, backupSettings), []byte("broken")))
	b = rebootPlan(c)
	if !b.broken || c.status()["schedule"].(M)["issue"] != "schedule_config" {
		t.Fatal("configuration corruption not reported")
	}
	needProblem(t, "schedule_config", func() { enablePlan(c, 14) })
	must(c.s.Ping())
}

func TestScheduleTimingFailureRetentionAndRecovery(t *testing.T) {
	c, now := scheduleFixture(t)
	b := c.backups
	must(os.Mkdir(b.dir, 0700))
	token := str(c.s.atomic(func(q tx) M { return q.admin("register", "before-backup", "writer") })["token"])
	enablePlan(c, 2)
	b.due(t.Context())
	if b.plan.Issue != "" || len(b.plan.Files) != 1 || !b.plan.Next.Equal(now.Add(5*time.Minute)) {
		t.Fatalf("first run %q, time %v", b.plan.Issue, b.plan.Next)
	}
	first := b.plan.Files[0]
	saved := filepath.Join(b.dir, first.Name)
	cipher, err := os.ReadFile(saved)
	must(err)
	if !bytes.HasPrefix(cipher, []byte("age-encryption.org/v1")) || bytes.Contains(cipher, []byte("before-backup")) || bytes.Contains(cipher, []byte("SQLite format")) || bytes.Contains(cipher, []byte(scheduleSecret)) {
		t.Fatal("invalid ciphertext")
	}
	if st, err := os.Stat(saved); err != nil || st.Size() != first.Size || (strictMode && st.Mode().Perm() != 0600) {
		t.Fatal("snapshot size or permissions")
	}
	foreign := filepath.Join(b.dir, "layolink-20010101-000000-0123456789abcdef.db.age")
	must(os.WriteFile(foreign, cipher, 0600))
	c.s.atomic(func(q tx) M { return q.admin("register", "after-backup", "editor") })
	// A restart before the scheduled minute should not duplicate the first job.
	b = rebootPlan(c)
	b.due(t.Context())
	if len(b.plan.Files) != 1 {
		t.Fatal("duplicate on restart")
	}
	*now = now.Add(5 * time.Minute)
	old := b.dir
	b.dir = filepath.Join(old, "missing")
	b.due(t.Context())
	if b.plan.Issue != "schedule_folder" || !b.plan.Next.Equal(now.Add(time.Hour)) || len(b.plan.Files) != 1 {
		t.Fatal("did not retain and retry")
	}
	b.dir = old
	b = rebootPlan(c)
	*now = now.Add(72*time.Hour + time.Minute)
	b.due(t.Context())
	b.due(t.Context())
	if len(b.plan.Files) != 2 || b.plan.Issue != "" || !b.plan.Next.Equal(now.Add(24*time.Hour-time.Minute)) {
		t.Fatal("missed period not coalesced")
	}
	second := b.plan.Files[1]
	// Confirm the exact scheduled ciphertext restores through the normal
	// restore path and never resurrects the old token.
	needProblem(t, "backup_invalid", func() { c.s.restore(c.v.dir, "invalid passphrase", bytes.NewReader(cipher)) })
	c.s.restore(c.v.dir, scheduleSecret, bytes.NewReader(cipher))
	c.s.atomic(func(q tx) M {
		if q.one("SELECT id FROM devices WHERE id='before-backup' AND token IS NULL") == nil || q.one("SELECT id FROM devices WHERE id='after-backup' OR token=?", hash(token)) != nil {
			t.Fatal("restore was not the saved state")
		}
		return nil
	})
	next := b.plan.Next
	c.changeSchedule(M{"operation": "run", "revision": float64(1)})
	b.due(t.Context())
	if b.plan.Issue != "" || len(b.plan.Files) != 2 || b.plan.Files[0] != second || !b.plan.Next.Equal(next) {
		t.Fatal("manual run or rotation")
	}
	if _, err = os.Stat(saved); !os.IsNotExist(err) {
		t.Fatal("old owned snapshot not removed")
	}
	if data, err := os.ReadFile(foreign); err != nil || !bytes.Equal(data, cipher) {
		t.Fatal("foreign snapshot changed")
	}
	c.changeSchedule(M{"operation": "save", "revision": float64(1), "at": "04:12", "keep": float64(1)})
	b = rebootPlan(c)
	if len(b.plan.Files) != 2 || !b.plan.Next.Equal(now.Add(71*time.Minute)) || b.plan.Pass != scheduleSecret {
		t.Fatal("edit changed credentials or expired backups prematurely")
	}
	// A database fault cannot trigger retention or leave a temporary file.
	original := b.s.path
	b.s.path = filepath.Join(filepath.Dir(original), "missing.db")
	*now = b.plan.Next
	b.due(t.Context())
	if _, err := os.Stat(b.s.path); !os.IsNotExist(err) {
		t.Fatal("snapshot re-created the missing database")
	}
	b.s.path = original
	if b.plan.Issue == "" || len(b.plan.Files) != 2 {
		t.Fatal("failed snapshot lost backups")
	}
	files, err := os.ReadDir(b.dir)
	must(err)
	if len(files) != 3 {
		t.Fatal("unexpected partial file")
	}
	for _, entry := range files {
		if !backupName.MatchString(entry.Name()) {
			t.Fatal("temporary or plaintext file leaked")
		}
	}
}

func TestScheduleRotationRejectsUnowned(t *testing.T) {
	c, _ := scheduleFixture(t)
	b := c.backups
	must(os.Mkdir(b.dir, 0700))
	file := "layolink-20261224-030000-abcd1234abcd5678.db.age"
	target := filepath.Join(b.dir, file)
	other := filepath.Join(filepath.Dir(b.dir), "outside.age")
	must(os.WriteFile(other, []byte("data"), 0600))
	hash := sha256.Sum256([]byte("data"))
	old := backupReceipt{Name: file, Size: 4, SHA256: hex.EncodeToString(hash[:])}
	latest := backupReceipt{Name: "latest"}
	must(os.WriteFile(target, []byte("edit"), 0600))
	if _, issue, _ := b.prune(t.Context(), []backupReceipt{old, latest}, 1); issue != "schedule_cleanup" {
		t.Fatal("replacement not detected")
	}
	if d, e := os.ReadFile(target); e != nil || string(d) != "edit" {
		t.Fatal("edited file removed")
	}
	must(os.Remove(target))
	if err := os.Symlink(other, target); err == nil {
		if _, issue, _ := b.prune(t.Context(), []backupReceipt{old, latest}, 1); issue != "schedule_cleanup" {
			t.Fatal("link followed")
		}
		if _, err := os.Lstat(target); err != nil {
			t.Fatal("link removed")
		}
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	old.Name = "../outside.age"
	b.prune(t.Context(), []backupReceipt{old, latest}, 1)
	if d, e := os.ReadFile(other); e != nil || string(d) != "data" {
		t.Fatal("outside file changed")
	}
}

func TestScheduleWorkerAndCancellation(t *testing.T) {
	c, _ := scheduleFixture(t)
	b := c.backups
	must(os.Mkdir(b.dir, 0700))
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); b.run(ctx) }()
	defer func() { stop(); <-done }()
	enablePlan(c, 14)
	deadline := time.Now().Add(45 * time.Second)
	for {
		m := b.status()
		if m["last"] != nil && m["running"] == false {
			break
		}
		if m["issue"] != "" || time.Now().After(deadline) {
			t.Fatalf("worker failed: %v", m["issue"])
		}
		time.Sleep(20 * time.Millisecond)
	}
	stop()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("worker shutdown")
	}
}

func TestScheduleSnapshotReadsCommittedWAL(t *testing.T) {
	c, _ := scheduleFixture(t)
	b := c.backups
	must(os.Mkdir(b.dir, 0700))
	c.s.atomic(func(q tx) M { return q.admin("register", "committed", "editor") })
	// Occupy the only sync connection and keep a write uncommitted while the
	// scheduler opens a separate SQLite reader. It must see only the first row.
	tr, err := c.s.Begin()
	must(err)
	defer tr.Rollback()
	tx{tr}.admin("register", "uncommitted", "reader")
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	file, issue, _ := b.snapshot(ctx, scheduleSecret)
	if issue != "" {
		t.Fatalf("snapshot with live writer: %s", issue)
	}
	must(tr.Commit())
	f, err := os.Open(filepath.Join(b.dir, file.Name))
	must(err)
	defer f.Close()
	path := filepath.Join(t.TempDir(), "verified.db")
	decryptSnapshot(f, scheduleSecret, path)
	db, err := sql.Open("sqlite", path)
	must(err)
	defer db.Close()
	var id string
	must(db.QueryRow("SELECT group_concat(id) FROM devices").Scan(&id))
	if id != "committed" {
		t.Fatal("backup missed committed WAL data or included uncommitted changes")
	}
	var count int
	must(c.s.QueryRow("SELECT count(*) FROM devices").Scan(&count))
	if count != 2 {
		t.Fatal("backup changed the live database")
	}
}

func TestBackupFailureClassification(t *testing.T) {
	for _, tc := range []struct {
		err    error
		reason string
	}{
		{syscall.EPERM, "denied"}, {syscall.EACCES, "denied"}, {syscall.EROFS, "readonly"},
		{syscall.ENOSPC, "space"}, {syscall.EDQUOT, "quota"}, {syscall.EOPNOTSUPP, "unsupported"},
		{syscall.ENOSYS, "unsupported"}, {syscall.EINVAL, "unknown"}, {errors.New("permission denied: " + scheduleSecret), "unknown"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			err := &os.PathError{Op: "create", Path: scheduleSecret, Err: tc.err}
			defer func() {
				p, ok := recover().(problem)
				if !ok || p.status != 422 || p.data["error"] != "schedule_write" {
					t.Fatal("probe protocol")
				}
				b, e := json.Marshal(p.data)
				if e != nil || bytes.Contains(b, []byte(scheduleSecret)) || len(p.data) != 2 {
					t.Fatal("unsafe diagnostic")
				}
				if *p.data["failure"].(*backupFailure) != (backupFailure{"probe_create", tc.reason}) {
					t.Fatal("incorrect cause")
				}
			}()
			checkProbe("probe_create", err)
		})
	}
}

func TestBackupFailurePersistenceAndRetry(t *testing.T) {
	c, now := scheduleFixture(t)
	b := c.backups
	must(os.Mkdir(b.dir, 0700))
	// A pre-diagnostics vault record must still be usable.
	must(c.v.save(backupSettings, M{"At": "03:00", "Keep": 14, "Issue": "schedule_write", "Pass": scheduleSecret, "Next": *now}))
	b = rebootPlan(c)
	if b.broken || b.status()["failure"] != nil || b.status()["issue"] != "schedule_write" {
		t.Fatal("legacy schedule")
	}
	real := b.s.path
	b.s.path = filepath.Join(t.TempDir(), "missing.db")
	b.due(t.Context())
	b.s.path = real
	b = rebootPlan(c)
	status := b.status()
	if status["issue"] != "schedule_snapshot" || b.plan.Failure == nil || *b.plan.Failure != (backupFailure{"snapshot", "unknown"}) {
		t.Fatal("missing failure on reload")
	}
	raw, err := json.Marshal(status)
	must(err)
	if bytes.Contains(raw, []byte("missing.db")) || bytes.Contains(raw, []byte(scheduleSecret)) {
		t.Fatal("leaked failure")
	}
	*now = b.plan.Next
	b.due(t.Context())
	b = rebootPlan(c)
	if b.status()["issue"] != "" || b.status()["failure"] != nil || len(b.plan.Files) != 1 {
		t.Fatal("stale diagnostic after retry")
	}
}
