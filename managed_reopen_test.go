package main

import (
	"bytes"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func phasePanic(f func()) (caught bool) {
	defer func() { caught = recover() != nil }()
	f()
	return false
}

// These tests use only disposable files and the package's real vault/SQLite
// functions. No server, migration, credentials or external services required.
func TestPhaseReopenNoRecreation(t *testing.T) {
	dir := t.TempDir()
	private := filepath.Join(dir, "private")
	database := filepath.Join(dir, "sync.db")
	if !phasePanic(func() { openVault(private, storeReopening) }) {
		t.Fatal("accepted missing vault")
	}
	if _, err := os.Lstat(private); !os.IsNotExist(err) {
		t.Fatal("created missing vault")
	}
	must(os.Mkdir(private, 0700))
	if !phasePanic(func() { openVault(private, storeReopening) }) {
		t.Fatal("recreated missing master")
	}
	if files, e := os.ReadDir(private); e != nil || len(files) != 0 {
		t.Fatal("unexpected vault write")
	}
	if !phasePanic(func() { s := openStoreMode(database, storeReopening); s.Close() }) {
		t.Fatal("recreated missing database")
	}
	if _, err := os.Lstat(database); !os.IsNotExist(err) {
		t.Fatal("created missing database")
	}
	v := newVault(private)
	if !phasePanic(func() { v.bindChecked(dir, false, true) }) {
		t.Fatal("recreated missing binding")
	}
	if v.exists("volumes") {
		t.Fatal("created missing binding")
	}
	for _, n := range []string{"sync.db", "sync.db-wal", "sync.db-shm", ".layolink-volume"} {
		if _, err := os.Lstat(filepath.Join(dir, n)); !os.IsNotExist(err) {
			t.Fatal("artifacts after refusal")
		}
	}
}

func TestPhaseReopenNoRepair(t *testing.T) {
	dir := t.TempDir()
	private := filepath.Join(dir, "private")
	v := newVault(private)
	b := v.bind(dir, false)
	path := filepath.Join(dir, ".layolink-volume")
	must(os.Remove(path)) // only this test's synthetic marker
	if !phasePanic(func() { v.bindChecked(dir, false, true) }) {
		t.Fatal("repaired incomplete binding")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("wrote marker during failed reopen")
	}
	must(os.WriteFile(path, []byte(b.ID), 0600))
	database := filepath.Join(dir, "sync.db")
	f, e := os.OpenFile(database, os.O_EXCL|os.O_CREATE|os.O_RDWR, 0600)
	must(e)
	must(f.Close())
	s := openStoreMode(database, storeEnrolling)
	_, e = s.Exec("INSERT INTO config(k,v) VALUES('phase-regression','persisted')")
	must(e)
	must(s.Close())
	if !phasePanic(func() { v.bindChecked(dir, false, true) }) {
		t.Fatal("accepted incomplete binding")
	}
	b.Ready = true
	must(v.save("volumes", b))
	reopened := openVault(private, storeReopening)
	if reopened.bindChecked(dir, false, true) != b {
		t.Fatal("binding changed")
	}
	again := openStoreMode(database, storeReopening)
	defer again.Close()
	var got string
	must(again.QueryRow("SELECT v FROM config WHERE k='phase-regression'").Scan(&got))
	if got != "persisted" {
		t.Fatal("prior state lost")
	}
}

func TestPhaseReopenRejectsChangedDatabase(t *testing.T) {
	for _, kind := range []string{"empty", "unrelated"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "sync.db")
			if kind == "empty" {
				must(os.WriteFile(p, nil, 0600))
			} else {
				db, e := sql.Open("sqlite", p)
				must(e)
				_, e = db.Exec("CREATE TABLE unrelated(k TEXT PRIMARY KEY)")
				must(e)
				must(db.Close())
			}
			before, e := os.ReadFile(p)
			must(e)
			if !phasePanic(func() { s := openStoreMode(p, storeReopening); s.Close() }) {
				t.Fatal("initialized a substitute DB")
			}
			after, e := os.ReadFile(p)
			must(e)
			list, e := os.ReadDir(dir)
			must(e)
			if !bytes.Equal(before, after) || len(list) != 1 {
				t.Fatal("unexpected change before rejection")
			}
		})
	}
}

func TestPhaseReopenURIEscapes(t *testing.T) {
	p := filepath.Join(t.TempDir(), "synthetic # 50%", "sync.db")
	must(os.Mkdir(filepath.Dir(p), 0700))
	must(os.WriteFile(p, nil, 0600))
	s := openStoreMode(p, storeEnrolling)
	must(s.Close())
	again := openStoreMode(p, storeReopening)
	defer again.Close()
	if again.path != p {
		t.Fatal("lost original file path")
	}
}

func TestPhaseEnrollmentRefusesUnexpectedMaster(t *testing.T) {
	dir := t.TempDir()
	must(os.WriteFile(filepath.Join(dir, "master"), bytes.Repeat([]byte{9}, 32), 0600))
	if !phasePanic(func() { openVault(dir, storeEnrolling) }) {
		t.Fatal("adopted unexpected master on new setup")
	}
	after, e := os.ReadFile(filepath.Join(dir, "master"))
	must(e)
	if !bytes.Equal(after, bytes.Repeat([]byte{9}, 32)) {
		t.Fatal("changed pre-existing master")
	}
}
