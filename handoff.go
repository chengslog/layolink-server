package main

import (
	"encoding/json"
	"reflect"
	"strconv"
)

func (t tx) packetAt(rev float64) M {
	if rev == t.head() {
		return obj(parse(t.get("view"))["packet"])
	}
	var view M
	rr, err := t.Query("SELECT data FROM events WHERE rev<=? ORDER BY rev", rev)
	must(err)
	defer rr.Close()
	for rr.Next() {
		var data string
		must(rr.Scan(&data))
		view = replay(view, parse(data))
	}
	must(rr.Err())
	return obj(view["packet"])
}
func (t tx) checkpoint() float64 {
	if s := t.get("confirmed"); s != "" {
		v, err := strconv.ParseFloat(s, 64)
		must(err)
		return v
	}
	last := num(t.one("SELECT coalesce(max(rev),0) AS rev FROM claims WHERE done=1")["rev"])
	if last > 0 {
		t.set("confirmedPacket", encode(t.packetAt(last)))
	}
	t.set("confirmed", encode(last))
	return last
}
func (t tx) pending() M      { return t.one("SELECT rev,device,request FROM claims WHERE done=0") }
func (t tx) held() M         { return t.one("SELECT * FROM reservation WHERE expires>?", now()) }
func (t tx) ticket(id any) M { return t.one("SELECT * FROM requests WHERE request=?", id) }
func (t tx) multiple() bool {
	return num(t.one("SELECT count(*) AS n FROM devices WHERE role='writer' AND token IS NOT NULL")["n"]) > 1
}
func protocol() M {
	return M{"protocol": 2, "leaseMs": 30000, "readback": "afterPacket", "phases": A{"reserve", "begin", "guard", "confirm"}}
}
func (t tx) capabilities(d M) M {
	m := protocol()
	m["role"] = d["role"]
	m["multiple"] = t.multiple()
	m["confirmed"] = t.checkpoint()
	return m
}
func (t tx) freeze(p M) {
	t.run("INSERT OR IGNORE INTO requests(request,device,rev,phase) VALUES(?,?,?,'frozen')", p["request"], p["device"], p["rev"])
	t.run("UPDATE requests SET phase='frozen' WHERE request=?", p["request"])
}
func (t tx) admin(cmd, id, arg string) M {
	p := t.pending()
	switch cmd {
	case "register":
		require(valid(id) && in(arg, "editor", "writer", "reader"))
		check(t.one("SELECT id FROM devices WHERE id=?", id) == nil, 409, "duplicate")
		token := secret(32)
		t.run("INSERT INTO devices(id,token,role) VALUES(?,?,?)", id, hash(token), arg)
		return M{"token": token}
	case "role", "revoke":
		require(t.one("SELECT id FROM devices WHERE id=? AND token IS NOT NULL", id) != nil)
		if cmd == "role" {
			require(in(arg, "editor", "writer", "reader") && p["device"] != id)
			// A mobile readback cannot attest to a desktop writeback after promotion.
			if t.one("SELECT role FROM devices WHERE id=?", id)["role"] != arg {
				t.run("DELETE FROM config WHERE k=?", "seen:"+hash(t.get("epoch"))+":"+hash(id))
			}
			t.run("UPDATE devices SET role=? WHERE id=?", arg, id)
		} else {
			t.run("UPDATE devices SET token=NULL WHERE id=?", id)
		}
		t.run("DELETE FROM reservation WHERE device=?", id)
		if p["device"] == id {
			t.freeze(p)
		}
	case "recover":
		t.set("epoch", secret(32))
		t.run("UPDATE devices SET token=NULL")
		t.run("DELETE FROM reservation")
		if p != nil {
			t.freeze(p)
		}
	case "freeze", "settle", "abandon":
		require(p != nil && encode(p["rev"]) == id)
		t.checkpoint()
		if cmd == "settle" {
			require(t.ticket(p["request"])["base"] == nil)
			t.run("UPDATE claims SET done=1 WHERE rev=?", p["rev"])
			break
		}
		require(p["request"] == arg)
		if cmd == "freeze" {
			t.freeze(p)
			break
		}
		require(t.ticket(arg)["phase"] == "frozen")
		t.run("UPDATE requests SET phase='abandoned' WHERE request=?", arg)
		t.run("DELETE FROM claims WHERE request=?", arg)
		t.run("DELETE FROM config WHERE k='writingPacket'")
	default:
		require(false)
	}
	return M{"ok": true}
}
func (t tx) origins() M {
	m := parse(t.get("origins"))
	if m == nil {
		return M{}
	}
	return m
}
func (t tx) witnessed(local, expected M) bool {
	if len(expected) == 0 {
		return true
	}
	if local == nil || local["direction"] != "chaoxi-desktop-v1" || local["profile"] != obj(parse(t.get("view"))["packet"])["profile"] {
		return false
	}
	validate(local)
	tables := map[string]map[string]M{}
	for _, k := range kinds {
		tables[k], _ = indexed(rows(local, k))
	}
	for key, v := range expected {
		if key == "companyOrder" {
			if !reflect.DeepEqual(or(local[key], A{}), v) {
				return false
			}
			continue
		}
		var parts [2]string
		must(json.Unmarshal([]byte(key), &parts))
		k := parts[0]
		row := tables[k][parts[1]]
		if v == nil {
			if row != nil {
				return false
			}
		} else if row == nil || !reflect.DeepEqual(projection(k, row), projection(k, obj(v))) {
			return false
		}
	}
	return true
}
func (t tx) advance(rev float64, p M) {
	t.set("confirmedPacket", encode(p))
	t.set("confirmed", encode(rev))
	t.set("origins", "{}")
}
func (t tx) afterPush(d, b M, rev float64, p M) {
	if d["role"] != "writer" {
		return
	}
	local := obj(b["afterPacket"])
	if local == nil && b["after"] == 0.0 {
		local = obj(b["seed"])
	}
	if local == nil {
		return
	}
	if matches(local, p) {
		t.advance(rev, p)
		return
	}
	seen := t.origins()
	for _, v := range arr(b["changes"]) {
		c := obj(v)
		seen[pair(str(c["kind"]), str(c["id"]))] = c["value"]
	}
	if o := obj(obj(b["orders"])["companyOrder"]); o != nil {
		seen["companyOrder"] = o["after"]
	}
	check(t.witnessed(local, seen), 409, "checkpoint_changed")
	t.set("origins", encode(seen))
}
func (t tx) beforePush(d, b M) {
	if d["role"] != "writer" {
		return
	}
	_, after := b["after"]
	multi := t.multiple()
	if after {
		check(b["after"] == t.checkpoint(), 409, "checkpoint_changed")
	}
	if multi || after || b["afterPacket"] != nil {
		check(t.pending() == nil && t.held() == nil, 409, "claim_taken")
	}
	if multi && b["afterPacket"] != nil && b["seed"] == nil {
		check(b["after"] == t.checkpoint(), 409, "checkpoint_changed")
	}
}

// Only reservations expire. After begin, a missing acknowledgement requires readback.
func (t tx) writeback(path string, d, b M) M {
	check(d["role"] == "writer", 403, "forbidden")
	confirmed, rev, p, lease := t.checkpoint(), t.head(), t.pending(), t.held()
	if path == "writeback" {
		m := protocol()
		m["confirmed"] = confirmed
		m["rev"] = rev
		m["busy"] = nil
		m["receipts"] = true
		m["needsOrigin"] = len(t.origins()) > 0
		if lease != nil {
			m["expires"] = lease["expires"]
			m["busy"] = "reserved"
		}
		if p != nil {
			m["busy"] = "writing"
			p["frozen"] = t.ticket(p["request"])["phase"] == "frozen"
			m["pending"] = p
		}
		if confirmed != 0 && b["known"] != confirmed {
			m["packet"] = parse(t.get("confirmedPacket"))
		}
		return m
	}
	id, device := str(b["request"]), str(d["id"])
	require(nonempty(id) && jslen(id) < 220 && integer(b["rev"]) && num(b["rev"]) > 0)
	prior, record := t.one("SELECT * FROM claims WHERE request=?", id), t.ticket(id)
	if prior != nil {
		recovery := path == "reconcile"
		check(prior["rev"] == b["rev"] && (prior["device"] == device || recovery), 409, "claim_taken")
		if prior["done"] == 1.0 {
			return M{"state": "done"}
		}
		check(recovery == (record["phase"] == "frozen"), 409, "inspect_required")
		if path == "guard" {
			return M{"state": "valid", "rev": prior["rev"]}
		}
		if path != "confirm" && !recovery {
			return M{"state": "inspect"}
		}
		target := parse(t.get("writingPacket"))
		r := num(prior["rev"])
		if target == nil {
			target = t.packetAt(r)
		}
		if recovery || record["base"] != nil {
			check(matches(obj(b["afterPacket"]), target), 409, "readback_mismatch")
		}
		check(r > confirmed, 409, "checkpoint_changed")
		t.advance(r, target)
		t.run("DELETE FROM config WHERE k='writingPacket'")
		t.run("UPDATE claims SET done=1 WHERE request=?", id)
		t.run("UPDATE requests SET phase='done',ackBy=? WHERE request=?", device, id)
		return M{"state": "done"}
	}
	check(in(path, "reserve", "begin", "claim") && p == nil && b["rev"] == rev && rev > confirmed && t.one("SELECT rev FROM claims WHERE rev=?", rev) == nil, 409, "claim_taken")
	own := lease != nil && lease["device"] == device && lease["request"] == id && lease["rev"] == rev
	check(lease == nil || own, 409, "claim_taken")
	if path == "claim" {
		check(!t.multiple() && lease == nil, 409, "upgrade_bridge")
		check(record == nil, 409, "claim_taken")
		t.run("INSERT INTO requests(request,device,rev,phase) VALUES(?,?,?,'writing')", id, device, rev)
	} else {
		check(b["after"] == confirmed, 409, "checkpoint_changed")
		if path == "reserve" {
			check(t.witnessed(obj(b["beforePacket"]), t.origins()), 409, "checkpoint_changed")
			if own {
				return M{"state": "reserved", "expires": lease["expires"]}
			}
			check(record == nil, 409, "reservation_expired")
			expires := now() + 30000
			t.run("INSERT INTO requests(request,device,rev,base,phase) VALUES(?,?,?,?,'reserved')", id, device, rev, confirmed)
			t.run("INSERT OR REPLACE INTO reservation VALUES(1,?,?,?,?)", rev, device, id, expires)
			return M{"state": "reserved", "expires": expires}
		}
		check(own && record["phase"] == "reserved" && record["base"] == confirmed && num(lease["expires"]) > now(), 409, "reservation_expired")
		t.run("UPDATE requests SET phase='writing' WHERE request=?", id)
	}
	t.run("DELETE FROM reservation")
	t.run("INSERT INTO claims(rev,device,request) VALUES(?,?,?)", rev, device, id)
	t.set("writingPacket", encode(t.packetAt(rev)))
	return M{"state": "granted"}
}
