package main

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Signal only once the handler has authenticated and entered its wait select.
type watchContext struct {
	context.Context
	waiting chan struct{}
}

func (c watchContext) Done() <-chan struct{} {
	select {
	case c.waiting <- struct{}{}:
	default:
	}
	return c.Context.Done()
}

func TestWatchRechecksPairing(t *testing.T) {
	for _, tc := range []struct {
		cmd    string
		status int
	}{{"revoke", 401}, {"role", 403}, {"cancel", 200}} {
		t.Run(tc.cmd, func(t *testing.T) {
			s := newTestStore(t, filepath.Join(t.TempDir(), "library"))
			auth := s.atomic(func(q tx) M {
				m := q.admin("register", "mobile", "editor")
				m["epoch"] = hash(q.get("epoch"))
				return m
			})
			a := &activity{}
			h := s.syncHandler(a)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			waiting := make(chan struct{}, 1)
			req := httptest.NewRequestWithContext(watchContext{ctx, waiting}, "POST", "/v1/watch", strings.NewReader(encode(M{"epoch": auth["epoch"], "rev": 0})))
			req.Header.Set("Authorization", "Bearer "+str(auth["token"]))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			done := make(chan struct{})
			go func() { defer close(done); h.ServeHTTP(w, req) }()
			select {
			case <-waiting:
			case <-time.After(3 * time.Second):
				t.Fatal("watch did not start")
			}
			if tc.cmd == "cancel" {
				cancel()
			} else {
				s.atomic(func(q tx) M { return q.admin(tc.cmd, "mobile", "reader") })
				a.published()
			}
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("watch did not exit")
			}
			if w.Code != tc.status || strings.Contains(w.Body.String(), "rev") || a.last != "" {
				t.Fatalf("unexpected watch response or presence, HTTP %d", w.Code)
			}
		})
	}
}
