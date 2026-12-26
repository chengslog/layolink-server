package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/google/uuid"
	_ "modernc.org/sqlite"
	"net/url"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
)

type problem struct {
	status int
	data   M
}

func check(ok bool, status int, code string, extra ...M) {
	if !ok {
		m := M{"error": code}
		if len(extra) > 0 {
			for k, v := range extra[0] {
				m[k] = v
			}
		}
		panic(problem{status, m})
	}
}
func require(ok bool) { check(ok, 422, "invalid") }
func must(err error) {
	if err != nil {
		panic(err)
	}
}
func secret(n int) string {
	b := make([]byte, n)
	_, err := rand.Read(b)
	must(err)
	return hex.EncodeToString(b)
}
func hash(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
func now() float64         { return float64(time.Now().UnixMilli()) }

type store struct {
	*sql.DB
	gate      *sync.RWMutex
	path      string
	pairValid func() bool
}
type tx struct{ *sql.Tx }

type storeOpenMode byte

const (
	storeDefault storeOpenMode = iota
	storeEnrolling
	storeReopening
)

func openStore(path string) store { return openStoreMode(path, storeDefault, "") }

// Managed roots already contain a checked database or an exclusively created
// new file. Do not implicitly create an empty database on a missing path.
func openStoreMode(path string, mode storeOpenMode, binding string) store {
	require((mode == storeDefault && binding == "") || (mode != storeDefault && len(binding) == 64))
	target := path + "?"
	if mode != storeDefault {
		require(mode == storeEnrolling || mode == storeReopening)
		// SQLite only applies mode=rw to a file: URI. A plain filename with
		// a query string can still recreate a vanished database.
		abs, err := filepath.Abs(path)
		must(err)
		if filepath.VolumeName(abs) != "" {
			abs = "/" + abs
		}
		uri := url.URL{Scheme: "file", Path: filepath.ToSlash(abs)}
		target = uri.String() + "?mode=rw&"
	}
	db, err := sql.Open("sqlite", target+"_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=trusted_schema(OFF)&_pragma=synchronous(FULL)&_txlock=immediate")
	must(err)
	opened := false
	defer func() {
		if !opened {
			_ = db.Close()
		}
	}()
	db.SetMaxOpenConns(1)
	if mode == storeReopening {
		// A same-path empty or unrelated file must not be initialized by
		// CREATE TABLE IF NOT EXISTS. Query only the expected schema first.
		var tables int
		must(db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('config','devices','events')").Scan(&tables))
		require(tables == 3)
		// Check the original pairing before running any schema or repair
		// statement. A valid database copied from another instance must
		// not be adopted. Backup restore deliberately preserves this local
		// row because it is outside the list of transferable data tables.
		var name, stored, epoch string
		must(db.QueryRow("SELECT type FROM sqlite_schema WHERE name='layolink_storage'").Scan(&name))
		require(name == "table")
		must(db.QueryRow("SELECT binding FROM layolink_storage WHERE singleton=1").Scan(&stored))
		require(same(stored, binding))
		must(db.QueryRow("SELECT v FROM config WHERE k='epoch'").Scan(&epoch))
		require(len(epoch) == 64)
	}
	_, err = db.Exec(`PRAGMA journal_mode=WAL;
 CREATE TABLE IF NOT EXISTS config(k TEXT PRIMARY KEY,v TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS article_assets(article TEXT NOT NULL,path TEXT NOT NULL,data BLOB NOT NULL CHECK(typeof(data)='blob' AND length(data) BETWEEN 1 AND 8388608),PRIMARY KEY(article,path));
 CREATE TABLE IF NOT EXISTS task_assets(task TEXT NOT NULL,path TEXT NOT NULL,data BLOB NOT NULL CHECK(typeof(data)='blob' AND length(data) BETWEEN 1 AND 8388608),PRIMARY KEY(task,path));
 CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY,token TEXT UNIQUE,role TEXT,n INTEGER DEFAULT 0);
 DROP INDEX IF EXISTS writer;
 CREATE TABLE IF NOT EXISTS events(rev INTEGER PRIMARY KEY,id TEXT UNIQUE,device TEXT,n INTEGER,digest TEXT,data TEXT);
 CREATE TABLE IF NOT EXISTS recurrence(source TEXT PRIMARY KEY,child TEXT UNIQUE);
 CREATE TABLE IF NOT EXISTS claims(rev INTEGER PRIMARY KEY,device TEXT,request TEXT UNIQUE,done INTEGER DEFAULT 0);
 CREATE TABLE IF NOT EXISTS reservation(slot INTEGER PRIMARY KEY CHECK(slot=1),rev INTEGER,device TEXT,request TEXT,expires INTEGER);
 CREATE TABLE IF NOT EXISTS requests(request TEXT PRIMARY KEY,device TEXT NOT NULL,rev INTEGER NOT NULL,base INTEGER,phase TEXT NOT NULL,ackBy TEXT);
 CREATE UNIQUE INDEX IF NOT EXISTS single_pending ON claims(done) WHERE done=0;`)
	must(err)
	if mode == storeEnrolling {
		_, err = db.Exec("CREATE TABLE layolink_storage(singleton INTEGER PRIMARY KEY CHECK(singleton=1), binding TEXT NOT NULL)")
		must(err)
		_, err = db.Exec("INSERT INTO layolink_storage VALUES(1,?)", binding)
		must(err)
	}
	_, err = db.Exec("INSERT OR IGNORE INTO config VALUES('epoch',?)", secret(32))
	must(err)
	opened = true
	return store{DB: db, gate: new(sync.RWMutex), path: path}
}
func (s store) atomic(fn func(tx) M) M {
	tr, err := s.Begin()
	must(err)
	defer tr.Rollback()
	result := fn(tx{tr})
	must(tr.Commit())
	return result
}
func (t tx) run(q string, args ...any) { _, err := t.Exec(q, args...); must(err) }
func (t tx) all(q string, args ...any) []M {
	rr, err := t.Query(q, args...)
	must(err)
	defer rr.Close()
	cols, err := rr.Columns()
	must(err)
	out := []M{}
	for rr.Next() {
		vals := make(A, len(cols))
		ptr := make(A, len(cols))
		for i := range vals {
			ptr[i] = &vals[i]
		}
		must(rr.Scan(ptr...))
		m := M{}
		for i, k := range cols {
			v := vals[i]
			if n, ok := v.(int64); ok {
				v = float64(n)
			}
			m[k] = v
		}
		out = append(out, m)
	}
	must(rr.Err())
	return out
}
func (t tx) one(q string, args ...any) M {
	a := t.all(q, args...)
	if len(a) == 0 {
		return nil
	}
	return a[0]
}
func (t tx) get(k string) string { return str(t.one("SELECT v FROM config WHERE k=?", k)["v"]) }
func (t tx) set(k, v string)     { t.run("INSERT OR REPLACE INTO config VALUES(?,?)", k, v) }
func (t tx) head() float64 {
	return num(t.one("SELECT coalesce(max(rev),0) AS rev FROM events")["rev"])
}
func (t tx) cursor(device any, rev float64) string {
	h := hmac.New(sha256.New, []byte(t.get("epoch")))
	h.Write([]byte(encode(A{device, rev})))
	return fmt.Sprintf("%.0f.%x", rev, h.Sum(nil))
}
func (t tx) remember(x M) {
	src := x["recurrenceSourceId"]
	if src == nil {
		return
	}
	prior := t.one("SELECT child FROM recurrence WHERE source=?", src)
	check((prior == nil || prior["child"] == x["id"]) && t.one("SELECT source FROM recurrence WHERE child=? AND source<>?", x["id"], src) == nil, 409, "recurrence_taken")
	t.run("INSERT OR IGNORE INTO recurrence VALUES(?,?)", src, x["id"])
}
func (t tx) build(b, view M) M {
	if view == nil {
		seed := obj(b["seed"])
		check(seed["direction"] == "chaoxi-desktop-v1" && seed["transfer"] == b["id"], 409, "seed_required")
		validate(seed)
		for _, r := range rows(seed, "tasks") {
			t.remember(obj(r))
		}
		return M{"seed": seed, "seq": obj(seed["snapshot"])["seq"], "transfer": b["id"]}
	}
	p := obj(view["packet"])
	check(b["seed"] == nil && b["profile"] == p["profile"], 422, "profile")
	changes, orders := arr(b["changes"]), obj(b["orders"])
	require(changes != nil && (len(changes) > 0 || b["receipt"] == true || b["discard"] == true || len(orders) > 0))
	if b["discard"] == true {
		require(len(changes) == 0 && b["receipt"] != true && orders == nil)
	}
	seen := map[string]bool{}
	cur := map[string]map[string]M{}
	ids := M{}
	for _, k := range kinds {
		cur[k], ids[k] = indexed(rows(p, k))
	}
	for _, v := range changes {
		c := obj(v)
		k, id := str(c["kind"]), str(c["id"])
		key := pair(k, id)
		val, has := c["value"]
		require(cur[k] != nil && valid(id) && !seen[key] && has && (val == nil || obj(val)["id"] == id))
		seen[key] = true
		version := num(obj(view["versions"])[key])
		old := cur[k][id]
		check(c["base"] == version, 409, "conflict", M{"kind": k, "id": id, "version": version, "deleted": old == nil})
		check(old != nil || version == 0, 409, "tombstone")
		check(old != nil || val != nil, 422, "missing")
		if k == "tasks" {
			t.remember(obj(val))
		}
	}
	next := M{}
	ids["companyOrder"] = or(p["companyOrder"], A{})
	for k, r := range orders {
		o := obj(r)
		require(ids[k] != nil && arr(o["after"]) != nil)
		check(reflect.DeepEqual(o["before"], ids[k]), 409, "order_conflict")
		next[k] = o["after"]
	}
	e := M{"changes": changes, "orders": next, "seq": num(obj(p["snapshot"])["seq"]) + 1, "transfer": uuid.NewString()}
	if b["receipt"] == true {
		e["received"] = b["id"]
	}
	return e
}
func (t tx) push(d, b M, digest string) M {
	check(d["role"] != "reader", 403, "forbidden")
	id := str(b["id"])
	require(valid(id) && jslen(id) < 199 && integer(b["n"]) && num(b["n"]) > 0)
	if prev := t.one("SELECT device,digest,rev FROM events WHERE id=?", id); prev != nil {
		check(prev["device"] == d["id"] && prev["digest"] == digest, 409, "id_reused")
		return M{"rev": prev["rev"], "retry": true}
	}
	nextN := num(d["n"]) + 1
	check(nextN == b["n"], 409, "sequence", M{"expected": nextN})
	check(b["epoch"] == hash(t.get("epoch")), 410, "reset_required")
	// New Windows clients check cross-ID trade candidates against this head.
	// Older clients continue to use per-row CAS alone.
	if head, ok := b["tradeRev"]; ok {
		check(head == t.head(), 409, "conflict")
	}
	t.beforePush(d, b)
	view := parse(t.get("view"))
	e := t.build(b, view)
	next := replay(view, e)
	p := obj(next["packet"])
	validate(p)
	check(len(encode(p)) <= 33554432, 413, "snapshot_too_large")
	t.set("view", encode(next))
	t.pruneAssets(arr(e["changes"]))
	rev := t.head() + 1
	t.afterPush(d, b, rev, p)
	t.run("DELETE FROM reservation")
	t.run("INSERT INTO events VALUES(?,?,?,?,?,?)", rev, id, d["id"], b["n"], digest, encode(e))
	t.run("UPDATE devices SET n=? WHERE id=?", b["n"], d["id"])
	return M{"rev": rev, "retry": false}
}
func (t tx) route(path, token string, b M, digest string) M {
	d := t.one("SELECT id,role,n FROM devices WHERE token=?", hash(token))
	check(d != nil, 401, "unauthorized")
	rev := t.head()
	next := num(d["n"]) + 1
	switch path {
	case "article-asset", "article-asset/upload":
		return t.articleAsset(d, b, path == "article-asset/upload")
	case "task-asset", "task-asset/upload":
		return t.taskAsset(d, b, path == "task-asset/upload")
	case "init":
		return M{"view": parse(t.get("view")), "device": d["id"], "next": next, "epoch": hash(t.get("epoch")), "cursor": t.cursor(d["id"], rev), "rev": rev, "writeback": t.capabilities(d)}
	case "receipts":
		return t.receipts(d, b)
	case "capabilities":
		return M{"writeback": t.capabilities(d)}
	case "push":
		return t.push(d, b, digest)
	case "pull":
		c := str(b["cursor"])
		start, err := strconv.Atoi(strings.SplitN(c, ".", 2)[0])
		check(err == nil && start >= 0 && float64(start) <= rev && t.cursor(d["id"], float64(start)) == c, 410, "reset_required")
		limit := or(b["limit"], 25.0)
		require(integer(limit) && num(limit) >= 1 && num(limit) <= 100)
		rr, err := t.Query("SELECT data FROM events WHERE rev>? ORDER BY rev LIMIT ?", start, limit)
		must(err)
		events := A{}
		size := 0
		func() {
			defer rr.Close()
			for rr.Next() {
				var s string
				must(rr.Scan(&s))
				size += len(s)
				if len(events) > 0 && size > 8388608 {
					break
				}
				events = append(events, json.RawMessage(s))
			}
			must(rr.Err())
		}()
		last := float64(start + len(events))
		return M{"events": events, "more": last < rev, "rev": last, "cursor": t.cursor(d["id"], last), "next": next}
	case "writeback", "reserve", "begin", "guard", "claim", "confirm", "reconcile":
		return t.writeback(path, d, b)
	}
	panic(problem{404, M{"error": "not_found"}})
}
