package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var fixturePin = "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))

// Browser fixtures never dial sockets or touch the host firewall.
func simulatedPorts(v vault, pass string) *portControl {
	p := newPortControl("192.168.7.21:18444", v)
	live := routerReadback{}
	p.run = func(_ context.Context, c routerCall, password string) (routerReadback, string) {
		if c.Fingerprint != fixturePin {
			return nil, "port_key_changed"
		}
		if password != pass {
			return nil, "port_password"
		}
		if c.Operation == "open" || c.Operation == "close" {
			c.beforeChange()
			if c.Operation == "open" {
				live[c.Target] = "open"
			} else {
				delete(live, c.Target)
			}
			if c.Target.Port == 21998 && c.Operation == "open" {
				return nil, "port_unknown"
			}
		}
		return live, ""
	}
	return p
}

func TestPortConsole(t *testing.T) {
	t.Setenv("HTTPS_PORT", "20443")
	dir := t.TempDir()
	v := newVault(filepath.Join(dir, "settings"))
	db := newTestStore(t, filepath.Join(dir, "data"))
	log := &activity{}
	c, _ := newConsole("192.168.7.21:18444", db, v, newCertificates(v, log), false)
	pass, sshPass := secret(16), secret(16)
	c.setPassword(pass)
	c.ports = simulatedPorts(v, sshPass)
	w := httptest.NewRecorder()
	csrf := c.issueSession(w)
	cookie := w.Result().Cookies()[0]
	request := func(b M) *http.Request {
		req := httptest.NewRequest("POST", "https://"+c.host+"/api/ports", strings.NewReader(encode(b)))
		req.RemoteAddr = "192.168.7.19:3450"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "https://"+c.host)
		req.Header.Set("X-LayoLink", "1")
		req.Header.Set("X-CSRF", csrf)
		req.AddCookie(cookie)
		return req
	}
	verify := func(req *http.Request, expected string) {
		t.Helper()
		rr := httptest.NewRecorder()
		c.ServeHTTP(rr, req)
		result := parse(rr.Body.String())
		if str(result["error"]) != expected || (expected == "" && (rr.Code != 200 || result["ok"] != true)) {
			t.Fatalf("expected %s, got %d %s", expected, rr.Code, str(result["error"]))
		}
		all := rr.Body.String() + encode(c.status())
		if strings.Contains(all, sshPass) || strings.Contains(all, pass) {
			t.Fatal("credential in output or status")
		}
	}
	api := func(op string, n int) M {
		b := M{"operation": op, "revision": c.ports.book.Revision, "password": pass, "sshPassword": sshPass}
		if op == "inspect" && c.ports.book.Fingerprint == "" {
			b["fingerprint"] = fixturePin
		}
		if op != "inspect" {
			b["port"] = n
			b["protocol"] = "tcp"
			b["name"] = "影音"
			b["confirmed"] = true
		}
		return b
	}
	for _, header := range []string{"Origin", "Cookie", "X-LayoLink", "X-CSRF"} {
		req := request(api("inspect", 0))
		req.Header.Del(header)
		verify(req, map[string]string{"Origin": "origin", "Cookie": "login_required", "X-LayoLink": "origin", "X-CSRF": "csrf"}[header])
	}
	req := request(api("inspect", 0))
	req.RemoteAddr = "203.0.113.9:4321"
	verify(req, "lan_only")
	req = request(api("inspect", 0))
	req.Header.Set("X-Forwarded-For", "192.168.7.21")
	verify(req, "lan_only")
	rr := httptest.NewRecorder()
	db.syncHandler(log).ServeHTTP(rr, request(api("inspect", 0)))
	if rr.Code != 404 {
		t.Fatal("port API reachable via public sync")
	}
	b := api("inspect", 0)
	b["password"] = "invalid"
	verify(request(b), "credentials")
	verify(request(api("open", 22080)), "port_first")
	b = api("inspect", 0)
	b["fingerprint"] = "untrusted"
	verify(request(b), "port_pin")
	if v.exists(portFile) {
		t.Fatal("saved a rejected pin")
	}
	verify(request(api("inspect", 0)), "")
	b = api("inspect", 0)
	b["host"] = "192.168.7.19"
	verify(request(b), "port_invalid")
	b = api("inspect", 0)
	b["fingerprint"] = fixturePin
	verify(request(b), "port_pin")
	for _, port := range []int{0, -1, 22, 80, 443, 445, 9999, 9443, 2049, 18443, 18444, 20443, 65536} {
		verify(request(api("open", port)), "port_invalid")
	}
	for _, v := range []any{"tcp;bad", "tcp udp", "TCP", nil} {
		b = api("open", 22080)
		b["protocol"] = v
		verify(request(b), "port_invalid")
	}
	for _, v := range []any{"22", "22079:22082", "22080;id", 1.9} {
		b = api("open", 22080)
		b["port"] = v
		verify(request(b), "port_invalid")
	}
	b = api("open", 22080)
	b["confirmed"] = false
	verify(request(b), "confirm")
	b = api("open", 22080)
	b["name"] = "x\n"
	verify(request(b), "port_name")
	b = api("open", 22080)
	b["sshPassword"] = ""
	verify(request(b), "port_password")
	b = api("open", 22080)
	b["name"] = "<b>本地名称</b>"
	verify(request(b), "")
	verify(request(b), "port_stale")
	verify(request(api("open", 22080)), "port_duplicate")
	verify(request(api("forget", 22080)), "port_stale")
	if c.ports.book.Rules[0].State != "open" {
		t.Fatal("readback lost")
	}
	loaded := newPortControl(c.host, v)
	if loaded.book.Revision != c.ports.book.Revision || loaded.book.Rules[0].Name != b["name"] {
		t.Fatal("local labels did not survive a restart")
	}
	var data M
	must(v.load(portFile, &data))
	if strings.Contains(encode(data), sshPass) || strings.Contains(encode(data), pass) {
		t.Fatal("password stored")
	}
	raw, err := os.ReadFile(filepath.Join(v.dir, portFile))
	must(err)
	if bytes.Contains(raw, []byte(fixturePin)) || bytes.Contains(raw, []byte(str(b["name"]))) {
		t.Fatal("unencrypted book")
	}
	verify(request(api("close", 22080)), "")
	verify(request(api("forget", 22080)), "")
	if len(c.ports.book.Rules) != 0 {
		t.Fatal("closed row retained")
	}
	verify(request(api("open", 21998)), "port_unknown")
	if !newPortControl(c.host, v).book.Pending {
		t.Fatal("lost in-flight flag")
	}
	verify(request(api("open", 22080)), "port_pending")
	verify(request(api("inspect", 0)), "")
	if c.ports.book.Pending || c.ports.book.Rules[0].State != "open" {
		t.Fatal("did not recover the remote result")
	}
	verify(request(api("close", 21998)), "")
	c.ports.busy.Lock()
	verify(request(api("inspect", 0)), "port_busy")
	c.ports.busy.Unlock()
	for i := 0; i < 3; i++ {
		b = api("open", 22080)
		b["sshPassword"] = "wrong"
		verify(request(b), "port_password")
	}
	verify(request(api("inspect", 0)), "port_slow")
	c.ports.failed = []time.Time{time.Now().Add(-6 * time.Minute)}
	verify(request(api("inspect", 0)), "")
	if c.ports.book.Pending {
		t.Fatal("login failure should not leave a write journal")
	}
}

func TestRouterScope(t *testing.T) {
	v := newVault(filepath.Join(t.TempDir(), "private"))
	for _, host := range []string{"localhost:22", "127.0.0.1:18444", "[::1]:18444", "8.8.8.8:1234", "192.168.9.1:18444", "169.254.0.2:18444"} {
		if newPortControl(host, v).gateway != "" {
			t.Fatal("enabled SSH for ineligible host")
		}
	}
	if newPortControl("192.168.8.131:18444", v).gateway != "192.168.8.1" {
		t.Fatal("gateway")
	}
	for _, s := range []string{"LLPORTS 1\ntcp 21234 open\ntcp 21234 open\nOK\n", "LLPORTS 1\nfoo 8080 open\nOK", "LLPORTS 1\n", "LLPORTS 1\ntcp 22 open\nOK", "arbitrary output", "LLPORTS 1\ntcp 9000 unchecked\nOK"} {
		if _, code := decodePorts(s, true); code != "port_unknown" {
			t.Fatal("untrusted router response accepted")
		}
	}
	if _, code := decodePorts("LLPORTS 1\nOK\n", false); code != "port_unknown" {
		t.Fatal("ignored exit status")
	}
}
