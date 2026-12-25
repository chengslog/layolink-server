package main

import (
	"context"
	"database/sql"
	"errors"
	"filippo.io/age"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const backupMax int64 = 4 << 30

var backupTables = []string{"config", "devices", "events", "recurrence", "claims", "reservation", "requests"}

// Only files created here are removed. A dedicated subdirectory on the private
// volume keeps temporary SQLite snapshots away from the legacy data volume.
func workspace(dir string) (string, func()) {
	tmp, err := os.MkdirTemp(dir, "work-")
	must(err)
	return tmp, func() { _ = os.RemoveAll(tmp) }
}
func copyCold(src, dst string, optional bool) {
	st, err := os.Lstat(src)
	if optional && errors.Is(err, os.ErrNotExist) {
		return
	}
	must(err)
	require(st.Mode().IsRegular() && (optional || st.Size() > 0))
	r, err := os.Open(src)
	must(err)
	defer r.Close()
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	must(err)
	defer f.Close()
	n, err := io.Copy(f, r)
	must(err)
	must(f.Sync())
	end, err := r.Stat()
	must(err)
	require(n == st.Size() && end.Size() == st.Size() && end.ModTime() == st.ModTime())
}
func healthy(db *sql.DB, allowSingleWriter bool) bool {
	var result string
	if db.QueryRow("PRAGMA integrity_check").Scan(&result) != nil || result != "ok" {
		return false
	}
	// Reject unexpected schema objects before running any queries on an uploaded database.
	var unsafe int
	if db.QueryRow("SELECT count(*) FROM sqlite_schema WHERE type NOT IN ('index','table') OR upper(sql) LIKE '%VIRTUAL TABLE%'").Scan(&unsafe) != nil || unsafe != 0 {
		return false
	}
	// Only the cold-copy migration may accept the pre-protocol-2 schema.
	// Insist on its original unique writer index and both new tables absent.
	// openStore upgrades the new copy, never the original database.
	var singleWriter int
	if allowSingleWriter {
		if db.QueryRow(`SELECT count(*) FROM sqlite_schema WHERE type='index' AND tbl_name='devices' AND name='writer'
			AND sql=? AND NOT EXISTS (SELECT 1 FROM sqlite_schema WHERE name IN ('requests','reservation','single_pending'))`,
			"CREATE UNIQUE INDEX writer ON devices(role) WHERE role='writer' AND token IS NOT NULL").Scan(&singleWriter) != nil {
			return false
		}
	}
	for _, table := range backupTables {
		if singleWriter == 1 && (table == "reservation" || table == "requests") {
			continue
		}
		var n int
		if db.QueryRow("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name=?", table).Scan(&n) != nil || n != 1 {
			return false
		}
	}
	var epoch string
	if db.QueryRow("SELECT v FROM config WHERE k='epoch'").Scan(&epoch) != nil || len(epoch) != 64 {
		return false
	}
	var count, head int64
	if db.QueryRow("SELECT count(*),coalesce(max(rev),0) FROM events").Scan(&count, &head) != nil || count != head {
		return false
	}
	if head != 0 {
		var view string
		if db.QueryRow("SELECT v FROM config WHERE k='view'").Scan(&view) != nil || !validView(view) {
			return false
		}
	}
	return true
}
func validView(view string) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	v := parse(view)
	validate(obj(v["packet"]))
	return obj(v["versions"]) != nil
}

// An optional legacy volume is mounted read-only. Copy its frozen WAL too;
// opening a live legacy DB directly would let SQLite checkpoint the original.
func migrate(oldDir, newDir string) bool {
	path := filepath.Join(newDir, "sync.db")
	if st, err := os.Lstat(path); err == nil {
		require(st.Mode().IsRegular() && st.Size() > 0)
		return false
	} else if !errors.Is(err, os.ErrNotExist) {
		must(err)
	}
	if oldDir == "" {
		return false
	}
	tmp, clean := workspace(newDir)
	defer clean()
	staged := filepath.Join(tmp, "sync.db")
	for _, suffix := range []string{"", "-wal", "-journal"} {
		copyCold(filepath.Join(oldDir, "sync.db"+suffix), staged+suffix, suffix != "")
	}
	db, err := sql.Open("sqlite", staged+"?_pragma=trusted_schema(OFF)")
	must(err)
	defer db.Close()
	require(healthy(db, true))
	dest := filepath.Join(tmp, "ready.db")
	_, err = db.Exec("VACUUM INTO ?", dest)
	must(err)
	ready, err := os.OpenFile(dest, os.O_RDWR, 0)
	must(err)
	defer ready.Close()
	must(ready.Sync())
	must(ready.Close())
	must(durableRename(dest, path))
	return true
}

func (s store) encryptedSnapshot(dir, pass string, w io.Writer) {
	s.encryptedSnapshotContext(context.Background(), dir, pass, w)
}
func (s store) encryptedSnapshotContext(ctx context.Context, dir, pass string, w io.Writer) {
	tmp, clean := workspace(dir)
	defer clean()
	path := filepath.Join(tmp, "backup.db")
	_, err := s.ExecContext(ctx, "VACUUM INTO ?", path)
	must(err)
	f, err := os.Open(path)
	must(err)
	defer f.Close()
	info, err := f.Stat()
	must(err)
	check(info.Size() <= backupMax, 413, "backup_size")
	recipient, err := age.NewScryptRecipient(pass)
	must(err)
	recipient.SetWorkFactor(17)
	enc, err := age.Encrypt(w, recipient)
	must(err)
	_, err = io.Copy(enc, backupReader{ctx, f})
	must(err)
	must(enc.Close())
}
func (s store) backupFile(dir, pass, path string) {
	f, err := os.CreateTemp(dir, "snapshot-*")
	must(err)
	defer os.Remove(f.Name())
	defer f.Close()
	s.encryptedSnapshot(dir, pass, f)
	must(f.Sync())
	must(f.Close())
	must(durableRename(f.Name(), path))
}
func decryptSnapshot(r io.Reader, pass, path string) {
	decodeSnapshot(r, pass, path, func(err error) { check(err == nil, 422, "backup_invalid") })
}

// Restore still reports malformed input uniformly. The scheduler can preserve
// the cause of I/O failures while verifying its own newly written ciphertext.
func decodeSnapshot(r io.Reader, pass, path string, checkRead func(error)) {
	identity, err := age.NewScryptIdentity(pass)
	must(err)
	identity.SetMaxWorkFactor(17)
	dec, err := age.Decrypt(r, identity)
	checkRead(err)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	must(err)
	defer f.Close()
	n, err := io.Copy(f, io.LimitReader(dec, backupMax+1))
	check(n <= backupMax, 413, "backup_size")
	checkRead(err)
	check(n > 0, 422, "backup_invalid")
	must(f.Close())
	db, err := sql.Open("sqlite", path+"?_pragma=trusted_schema(OFF)&_pragma=query_only(ON)")
	must(err)
	defer db.Close()
	check(healthy(db, false), 422, "backup_invalid")
}
func (s store) restore(dir, pass string, r io.Reader) {
	tmp, clean := workspace(dir)
	defer clean()
	path := filepath.Join(tmp, "restore.db")
	decryptSnapshot(r, pass, path)
	// Sync transactions take the read side of this gate. Nothing may change
	// between the pre-restore backup and committing the replacement.
	s.gate.Lock()
	defer s.gate.Unlock()
	s.atomic(func(t tx) M { check(t.pending() == nil && t.held() == nil, 409, "pending_restore"); return nil })
	s.backupFile(dir, pass, filepath.Join(dir, "before-restore.age"))
	ctx := context.Background()
	conn, err := s.Conn(ctx)
	must(err)
	defer conn.Close()
	_, err = conn.ExecContext(ctx, "ATTACH DATABASE ? AS incoming", path)
	must(err)
	defer conn.ExecContext(ctx, "DETACH DATABASE incoming")
	tr, err := conn.BeginTx(ctx, nil)
	must(err)
	defer tr.Rollback()
	t := tx{tr}
	// Pre-image snapshots may omit one or both asset tables. Never retain blobs
	// from the outgoing library, even if both snapshots share IDs and paths.
	t.run("DELETE FROM main.article_assets")
	if t.one("SELECT name FROM incoming.sqlite_schema WHERE type='table' AND name='article_assets'") != nil {
		t.run("INSERT INTO main.article_assets(article,path,data) SELECT article,path,data FROM incoming.article_assets")
	}
	t.run("DELETE FROM main.task_assets")
	if t.one("SELECT name FROM incoming.sqlite_schema WHERE type='table' AND name='task_assets'") != nil {
		t.run("INSERT INTO main.task_assets(task,path,data) SELECT task,path,data FROM incoming.task_assets")
	}
	for _, table := range backupTables {
		cols := []string{}
		for _, column := range t.all("PRAGMA main.table_info(" + table + ")") {
			cols = append(cols, str(column["name"]))
		}
		// Identifiers come only from the fixed local schema, never from the upload.
		fields := strings.Join(cols, ",")
		t.run("DELETE FROM main." + table)
		t.run("INSERT INTO main." + table + "(" + fields + ") SELECT " + fields + " FROM incoming." + table)
	}
	// Restoring an old backup must never reactivate revoked devices or old cursors.
	t.admin("recover", "", "")
	must(tr.Commit())
}
