package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPresenceWindow(t *testing.T) {
	sample := time.Now()
	for _, tc := range []struct {
		seen    time.Time
		revoked bool
		want    string
	}{
		{time.Time{}, false, "unseen"},
		{sample, false, "online"},
		{sample.Add(-90*time.Second + time.Nanosecond), false, "online"},
		{sample.Add(-90 * time.Second), false, "offline"},
		{sample.Add(time.Second), false, "offline"},
		{time.Time{}, true, "revoked"},
		{sample, true, "revoked"},
		{sample.Add(-24 * time.Hour), true, "revoked"},
	} {
		if got := devicePresence(sample, tc.seen, tc.revoked); got != tc.want {
			t.Errorf("age=%v revoked=%v: got %s, want %s", sample.Sub(tc.seen), tc.revoked, got, tc.want)
		}
	}
}

func TestConsolePresenceAndStorage(t *testing.T) {
	dir := t.TempDir()
	s := newTestStore(t, filepath.Join(dir, "custom-sync"))
	v := newVault(filepath.Join(dir, "custom-config"))
	log := &activity{}
	ui, _ := newConsole("192.168.5.2:18444", s, v, newCertificates(v, log), false)
	handler := s.syncHandler(log)
	register := func(id string) string {
		return str(s.atomic(func(q tx) M { return q.admin("register", id, "editor") })["token"])
	}
	phone, desktop := register("phone"), register("desktop")
	call := func(method, path, token string, want int) {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s: got %d, want %d", path, w.Code, want)
		}
		if strings.Contains(w.Body.String(), "custom-config") || strings.Contains(w.Body.String(), "custom-sync") || strings.Contains(w.Body.String(), "presenceWindowSeconds") {
			t.Fatal("private console metadata on sync port")
		}
	}
	checkStatus := func(first, second string) []M {
		t.Helper()
		status := ui.status()
		rows := status["devices"].([]M)
		if len(rows) != 2 || rows[0]["presence"] != first || rows[1]["presence"] != second {
			t.Fatalf("unexpected device states for %s/%s", first, second)
		}
		if status["presenceWindowSeconds"] != 90 || num(status["rev"]) != 0 {
			t.Fatal("incorrect presence window or changed sync revision")
		}
		if strings.Contains(encode(status), phone) || strings.Contains(encode(status), desktop) {
			t.Fatal("console leaked device token")
		}
		return rows
	}
	storage := ui.status()["storage"].(M)
	if storage["database"] != filepath.ToSlash(filepath.Join(dir, "custom-sync", "sync.db")) ||
		storage["privateDir"] != filepath.ToSlash(filepath.Join(dir, "custom-config")) ||
		num(storage["databaseBytes"]) <= 0 {
		t.Fatal("incorrect storage metadata")
	}
	call(http.MethodGet, "/health", "", 200)
	call(http.MethodPost, "/v1/init", strings.Repeat("0", 64), 401)
	call(http.MethodPost, "/v1/pull", phone, 410)
	if checkStatus("unseen", "unseen")[0]["last"] != "" {
		t.Fatal("unexpected activity")
	}
	call(http.MethodPost, "/v1/init", phone, 200)
	first := checkStatus("online", "unseen")[0]
	if _, err := time.Parse(time.RFC3339, str(first["last"])); err != nil {
		t.Fatal(err)
	}
	log.mu.Lock()
	log.devices["phone"] = time.Now().Add(-presenceWindow)
	log.mu.Unlock()
	call(http.MethodPost, "/v1/capabilities", desktop, 200)
	call(http.MethodPost, "/v1/pull", phone, 410)
	if checkStatus("offline", "online")[0]["last"] == "" {
		t.Fatal("lost last access after expiry")
	}
	call(http.MethodPost, "/v1/init", phone, 200)
	checkStatus("online", "online")
	s.atomic(func(q tx) M { return q.admin("revoke", "phone", "") })
	call(http.MethodPost, "/v1/init", phone, 401)
	checkStatus("revoked", "online")
	log.clearDevices()
	if checkStatus("revoked", "unseen")[1]["last"] != "" || ui.status()["last"] != "" {
		t.Fatal("activity carried across a database replacement")
	}
	// A restarted service has no live connection evidence, even with the same DB.
	call(http.MethodPost, "/v1/init", desktop, 200)
	checkStatus("revoked", "online")
	ui, _ = newConsole("192.168.5.2:18444", s, v, newCertificates(v, &activity{}), false)
	checkStatus("revoked", "unseen")
}
