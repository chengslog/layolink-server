package main

import (
	"net/http"
	"time"
)

// Capture the channel before reading the head so commits between inspection
// and sleep are observed. Never keep a SQLite transaction or restore gate open.
func (a *activity) subscription() <-chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.changes == nil {
		a.changes = make(chan struct{})
	}
	return a.changes
}

func (a *activity) published() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.changes != nil {
		close(a.changes)
		a.changes = nil
	}
}

func (s store) watch(w http.ResponseWriter, r *http.Request, a *activity, token, id string) {
	b := decode(body(r, 2048))
	require(integer(b["rev"]) && num(b["rev"]) >= 0)
	inspect := func() M {
		s.gate.RLock()
		defer s.gate.RUnlock()
		return s.atomic(func(t tx) M {
			d := t.one("SELECT id,role FROM devices WHERE token=?", hash(token))
			check(d != nil && d["id"] == id, 401, "unauthorized")
			check(in(d["role"], "writer", "editor"), 403, "forbidden")
			check(b["epoch"] == hash(t.get("epoch")), 410, "reset_required")
			head := t.head()
			check(num(b["rev"]) <= head, 410, "reset_required")
			return M{"rev": head}
		})
	}
	ch := a.subscription()
	result := inspect()
	if result["rev"] == b["rev"] {
		select {
		case <-r.Context().Done():
			return
		case <-ch:
		case <-time.After(18 * time.Second):
		}
		result = inspect()
	}
	a.record(id)
	send(w, 200, result)
}

// Receipts are a device's last self-reported local readback. A pull, ping,
// global writeback, or old client's presence must never imply a receipt.
func (t tx) receipts(d, b M) M {
	check(in(d["role"], "writer", "editor"), 403, "forbidden")
	rev := t.head()
	epoch := hash(t.get("epoch"))
	check(b["epoch"] == epoch, 410, "reset_required")
	prefix := "seen:" + epoch + ":"
	if verified, writing := b["verified"]; writing {
		require(len(b) == 3 && integer(verified) && str(b["cursor"]) != "")
		// Editors verify their local replica independently of desktop writeback.
		check(verified == rev && rev > 0 && b["cursor"] == t.cursor(d["id"], rev) &&
			(d["role"] == "editor" || rev == t.checkpoint()), 409, "checkpoint_changed")
		k := prefix + hash(str(d["id"]))
		if t.get(k) != encode(rev) {
			t.set(k, encode(rev))
		}
	} else {
		require(len(b) == 1)
	}
	devices := t.all("SELECT id,role FROM devices WHERE token IS NOT NULL ORDER BY rowid")
	for _, v := range devices {
		item := obj(v)
		k := prefix + hash(str(item["id"]))
		item["verified"] = t.one("SELECT CAST(v AS INTEGER) AS rev FROM config WHERE k=?", k)["rev"]
	}
	return M{"rev": rev, "devices": devices}
}

func (a *activity) addPresence(res M) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, v := range res["devices"].([]M) {
		d := obj(v)
		d["presence"] = devicePresence(time.Now(), a.devices[str(d["id"])], false)
	}
}
