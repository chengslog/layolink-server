package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func newConsole(host string, s store, v vault, c *certificates, migrated bool) (*console, string) {
	return openConsole(host, s, v, c, nil, migrated)
}

func newTestStore(t *testing.T, dir string) store {
	t.Helper()
	must(os.MkdirAll(dir, 0700))
	s := openStore(filepath.Join(dir, "sync.db"))
	t.Cleanup(func() { s.Close() })
	return s
}
func needProblem(t *testing.T, code string, fn func()) {
	t.Helper()
	defer func() {
		p, ok := recover().(problem)
		if !ok || p.data["error"] != code {
			t.Fatalf("expected %s", code)
		}
	}()
	fn()
}
func TestConsoleSecurity(t *testing.T) {
	dir := t.TempDir()
	v := newVault(filepath.Join(dir, "config"))
	s := newTestStore(t, filepath.Join(dir, "sync"))
	log := &activity{}
	c := newCertificates(v, log)
	host := "192.168.5.2:18444"
	ui, code := newConsole(host, s, v, c, false)
	pass := "long test password 123"
	makeRequest := func(cmd string, b M, cookie *http.Cookie, csrf string) *http.Request {
		req := httptest.NewRequest("POST", "https://"+host+"/api/"+cmd, strings.NewReader(encode(b)))
		req.RemoteAddr = "192.168.5.18:32200"
		req.Header.Set("Origin", "https://"+host)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-LayoLink", "1")
		req.Header.Set("X-CSRF", csrf)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		return req
	}
	serve := func(req *http.Request, n int) *httptest.ResponseRecorder {
		t.Helper()
		rr := httptest.NewRecorder()
		ui.ServeHTTP(rr, req)
		if rr.Code != n {
			t.Fatalf("%s got %d, want %d", req.URL.Path, rr.Code, n)
		}
		return rr
	}
	claim := M{"code": code, "password": pass}
	for _, src := range []string{"198.51.100.4:11", "100.64.1.2:11", "[fd00::1]:11"} {
		req := makeRequest("claim", claim, nil, "")
		req.RemoteAddr = src
		serve(req, 403)
	}
	for _, alias := range []string{"public.example.test", "admin.example.test:18443", "admin.example.test:18444"} {
		req := makeRequest("claim", claim, nil, "")
		req.Host = alias
		serve(req, 403)
		session := httptest.NewRequest("GET", "https://"+alias+"/api/session", nil)
		session.RemoteAddr = req.RemoteAddr
		serve(session, 403)
	}
	for _, header := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host"} {
		req := makeRequest("claim", claim, nil, "")
		req.Header.Set(header, "192.168.5.18")
		serve(req, 403)
	}
	req := makeRequest("claim", claim, nil, "")
	req.Header.Set("Origin", "https://malformed.example.test")
	serve(req, 403)
	req = makeRequest("claim", claim, nil, "")
	req.TLS = nil
	serve(req, 403)
	serve(makeRequest("claim", M{"code": "wrong", "password": pass}, nil, ""), 401)
	serve(makeRequest("status", M{}, nil, ""), 401)
	expiry := ui.claimUntil
	ui.claimUntil = time.Now().Add(-time.Second)
	serve(makeRequest("claim", claim, nil, ""), 403)
	ui.claimUntil = expiry
	rr := serve(makeRequest("claim", claim, nil, ""), 200)
	cookie := rr.Result().Cookies()[0]
	response := parse(rr.Body.String())
	csrf := str(response["csrf"])
	if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" || cookie.Domain != "" {
		t.Fatal("session cookie settings")
	}
	serve(makeRequest("claim", claim, nil, ""), 403)
	serve(makeRequest("status", M{}, cookie, "wrong"), 403)
	serve(makeRequest("status", M{}, cookie, csrf), 200)
	for _, action := range []string{"register", "role", "revoke", "configure", "renew", "freeze", "abandon", "backup", "schedule", "restore", "previous", "ports", "webdav", "services", "password"} {
		serve(makeRequest(action, M{}, nil, csrf), 401)
		serve(makeRequest(action, M{}, cookie, "wrong"), 403)
	}
	serve(makeRequest("password", M{"next": "a new unrelated passphrase"}, cookie, csrf), 401)
	serve(makeRequest("backup", M{"pass": pass}, cookie, csrf), 422)
	token := str(parse(serve(makeRequest("register", M{"id": "home", "role": "writer"}, cookie, csrf), 200).Body.String())["token"])
	if len(token) != 64 {
		t.Fatal("token length")
	}
	serve(makeRequest("register", M{"id": "home", "role": "writer"}, cookie, csrf), 409)
	serve(makeRequest("configure", M{"domain": fakeDomain, "zone": fakeZone, "access": fakeConfig.ID, "secret": fakeConfig.Secret, "wait": 180}, cookie, csrf), 422)
	serve(makeRequest("configure", M{"domain": fakeDomain, "zone": fakeZone, "access": fakeConfig.ID, "secret": fakeConfig.Secret, "wait": 180, "accepted": true}, cookie, csrf), 200)
	data := serve(makeRequest("status", M{}, cookie, csrf), 200).Body.String()
	for _, file := range []string{"admin", "dns"} {
		b, err := os.ReadFile(filepath.Join(v.dir, file))
		must(err)
		data += string(b)
	}
	for _, sensitive := range []string{code, pass, token, hash(token), fakeConfig.ID, fakeConfig.Secret, cookie.Value, str(response["recovery"])} {
		if sensitive == "" || strings.Contains(data, sensitive) {
			t.Fatal("sensitive value escaped")
		}
	}
	public := s.syncHandler(log)
	for _, path := range []string{"/", "/api/session", "/api/claim", "/app.js", "/api/status", "/v1/../api/claim"} {
		rr := httptest.NewRecorder()
		public.ServeHTTP(rr, httptest.NewRequest("GET", "https://"+fakeDomain+path, nil))
		if rr.Code < 400 || strings.Contains(rr.Body.String(), "csrf") {
			t.Fatal("management on public handler")
		}
	}
	// Polling never keeps an unattended session alive. Both an idle expiry
	// and the hard maximum require a new login, even with a matching CSRF.
	for _, idle := range []bool{true, false} {
		sample := httptest.NewRecorder()
		key := ui.issueSession(sample)
		short := sample.Result().Cookies()[0]
		expiring := ui.sessions[hash(short.Value)]
		before := expiring.idle
		serve(makeRequest("status", M{"touch": false}, short, key), 200)
		if ui.sessions[hash(short.Value)].idle != before {
			t.Fatal("polling extended login")
		}
		if idle {
			expiring.idle = time.Now().Add(-time.Second)
		} else {
			expiring.expires = time.Now().Add(-time.Second)
		}
		ui.sessions[hash(short.Value)] = expiring
		serve(makeRequest("role", M{"id": "home", "role": "reader"}, short, key), 401)
		serve(makeRequest("ports", M{}, short, key), 401)
		serve(makeRequest("webdav", M{}, short, key), 401)
		serve(makeRequest("services", M{}, short, key), 401)
	}
	serve(makeRequest("role", M{"id": "home", "role": "reader"}, cookie, csrf), 200)
	serve(makeRequest("revoke", M{"id": "home"}, cookie, csrf), 200)
	serve(makeRequest("logout", M{}, cookie, csrf), 200)
	serve(makeRequest("status", M{}, cookie, csrf), 401)
	loaded, newCode := newConsole(host, s, v, c, false)
	if newCode != "" {
		t.Fatal("claim reissued after restart")
	}
	ui = loaded
	rr = serve(makeRequest("login", M{"password": pass}, nil, ""), 200)
	old := rr.Result().Cookies()[0]
	oldCSRF := str(parse(rr.Body.String())["csrf"])
	reset := M{"code": response["recovery"], "password": "new longer test passphrase"}
	serve(makeRequest("reset", reset, nil, ""), 200)
	serve(makeRequest("reset", reset, nil, ""), 401)
	serve(makeRequest("status", M{}, old, oldCSRF), 401)
	for i := 0; i < 5; i++ {
		serve(makeRequest("login", M{"password": "bad"}, nil, ""), 401)
	}
	serve(makeRequest("login", M{"password": "bad"}, nil, ""), 429)
}

func TestManagementRotation(t *testing.T) {
	v := newVault(filepath.Join(t.TempDir(), "private"))
	log := &activity{}
	first, fp := localCertificate(v, "192.168.1.20")
	if first.Leaf.VerifyHostname("192.168.1.20") != nil || first.Leaf.VerifyHostname("admin.example.test") == nil {
		t.Fatal("unexpected LAN identity")
	}
	_, sameFP := localCertificate(v, "192.168.1.20")
	if fp != sameFP {
		t.Fatal("restart changed LAN identity")
	}
	m := new(managementTLS)
	m.current.Store(&first)
	m.refresh(v, "192.168.1.20", log)
	if m.current.Load() != &first || len(log.events) > 0 {
		t.Fatal("premature rotation")
	}
	first.Leaf.NotAfter = time.Now().Add(24 * time.Hour)
	m.refresh(v, "192.168.1.21", log)
	next, err := m.get(nil)
	if err != nil || next == &first || next.Leaf.VerifyHostname("192.168.1.21") != nil || time.Until(next.Leaf.NotAfter) < 300*24*time.Hour {
		t.Fatal("failed LAN rotation")
	}
	next.Leaf.NotAfter = time.Now().Add(24 * time.Hour)
	must(atomicFile(filepath.Join(v.dir, "console"), []byte("invalid")))
	m.refresh(v, "192.168.1.21", log)
	if m.current.Load() != next || log.events[0]["stage"] != "管理证书更新失败" {
		t.Fatal("lost previous identity on failed rotation")
	}
}
func TestEncryptedRestore(t *testing.T) {
	dir := t.TempDir()
	s := newTestStore(t, dir)
	pass := "disaster recovery password"
	var token, epoch string
	s.atomic(func(q tx) M {
		token = str(q.admin("register", "synthetic-restore", "writer")["token"])
		epoch = q.get("epoch")
		q.run("INSERT INTO claims(rev,device,request,done) VALUES(1,'synthetic-restore','old-request',0)")
		return nil
	})
	var b bytes.Buffer
	s.encryptedSnapshot(dir, pass, &b)
	if bytes.Contains(b.Bytes(), []byte("SQLite format")) || bytes.Contains(b.Bytes(), []byte("synthetic-restore")) {
		t.Fatal("plaintext snapshot")
	}
	needProblem(t, "pending_restore", func() { s.restore(dir, pass, bytes.NewReader(b.Bytes())) })
	s.atomic(func(q tx) M { q.run("DELETE FROM claims"); q.admin("register", "later", "reader"); return nil })
	needProblem(t, "backup_invalid", func() { s.restore(dir, "wrong password", bytes.NewReader(b.Bytes())) })
	corrupt := bytes.Clone(b.Bytes())
	corrupt[len(corrupt)-1] ^= 1
	needProblem(t, "backup_invalid", func() { s.restore(dir, pass, bytes.NewReader(corrupt)) })
	s.atomic(func(q tx) M {
		if q.one("SELECT id FROM devices WHERE id='later'") == nil {
			t.Fatal("bad upload replaced database")
		}
		return nil
	})
	s.restore(dir, pass, bytes.NewReader(b.Bytes()))
	s.atomic(func(q tx) M {
		if q.get("epoch") == epoch || q.one("SELECT id FROM devices WHERE token=?", hash(token)) != nil || q.one("SELECT id FROM devices WHERE id='later'") != nil || q.ticket("old-request")["phase"] != "frozen" {
			t.Fatal("incorrect restore state")
		}
		return nil
	})
	previous, err := os.Open(filepath.Join(dir, "before-restore.age"))
	must(err)
	defer previous.Close()
	decryptSnapshot(previous, pass, filepath.Join(dir, "verified.db"))
}
func TestPermissionsMigration(t *testing.T) {
	dir := t.TempDir()
	oldDir := filepath.Join(dir, "old")
	nextDir := filepath.Join(dir, "new")
	must(os.Mkdir(nextDir, 0700))
	if runtime.GOOS != "windows" {
		must(os.Chmod(nextDir, 0770))
	}
	v := newVault(filepath.Join(nextDir, "layolink"))
	must(v.save("dns", fakeConfig))
	if runtime.GOOS != "windows" {
		for _, path := range []string{"master", "dns"} {
			st, err := os.Stat(filepath.Join(v.dir, path))
			must(err)
			if st.Mode().Perm() != 0600 {
				t.Fatal("unsafe file permissions")
			}
		}
		st, err := os.Stat(nextDir)
		must(err)
		if st.Mode().Perm() != 0770 {
			t.Fatal("changed host ACL")
		}
		unsafe := filepath.Join(dir, "unsafe")
		must(os.Mkdir(unsafe, 0700))
		must(os.Chmod(unsafe, 0777))
		if privateDir(unsafe) == nil {
			t.Fatal("unsafe directory accepted")
		}
		keyPath := filepath.Join(v.dir, "master")
		must(os.Chmod(keyPath, 0660))
		needProblem(t, "invalid", func() { newVault(v.dir) })
		must(os.Chmod(keyPath, 0600))
		newVault(v.dir)
	}
	bad := filepath.Join(dir, "file")
	must(os.WriteFile(bad, nil, 0600))
	if privateDir(bad) == nil {
		t.Fatal("accepted file")
	}
	old := newTestStore(t, oldDir)
	var oldKey, epoch string
	old.atomic(func(q tx) M {
		oldKey = str(q.admin("register", "home", "writer")["token"])
		epoch = q.get("epoch")
		q.run("INSERT INTO claims VALUES(1,'home','pending',0)")
		return nil
	})
	before, err := os.ReadFile(filepath.Join(oldDir, "sync.db"))
	must(err)
	if !migrate(oldDir, nextDir) || migrate(oldDir, nextDir) {
		t.Fatal("migration did not run exactly once")
	}
	after, err := os.ReadFile(filepath.Join(oldDir, "sync.db"))
	must(err)
	if !bytes.Equal(before, after) {
		t.Fatal("legacy file modified")
	}
	s := newTestStore(t, nextDir)
	s.atomic(func(q tx) M {
		if q.get("epoch") != epoch || q.one("SELECT id FROM devices WHERE token=?", hash(oldKey))["id"] != "home" || q.pending()["request"] != "pending" {
			t.Fatal("legacy WAL or credentials lost")
		}
		return nil
	})
}

// The browser harness uses loopback listeners, a private test root, and a
// disposable directory supplied by the Python test. No test hooks in production.
func TestBrowserHost(t *testing.T) {
	dir := os.Getenv("LAYOLINK_BROWSER_TEST")
	if dir == "" {
		t.Skip("started by ci/browser.py")
	}
	if entries, e := os.ReadDir(dir); e != nil || len(entries) > 0 {
		t.Fatal("fresh test directory required")
	}
	v := newVault(filepath.Join(dir, "state"))
	s := newTestStore(t, filepath.Join(dir, "data"))
	log := &activity{}
	certs, f := simulated(t, v, log)
	certs.init()
	certs.pause = func(ctx context.Context, d time.Duration) error { return pauseDNS(ctx, 300*time.Millisecond) }
	local, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	pub, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	port := pub.Addr().(*net.TCPAddr).Port
	t.Setenv("HTTPS_PORT", "18443")
	admin, code := newConsole(local.Addr().String(), s, v, certs, false)
	admin.backups.dir = filepath.Join(dir, "backups")
	must(os.Mkdir(filepath.Join(dir, "Apps"), 0700))
	admin.apps = loadApps(filepath.Join(dir, "Apps"), v)
	must(os.WriteFile(filepath.Join(dir, "demo.ipa"), fixtureIPA(layoBundle, "7", "", 1), 0600))
	sshPass := secret(16)
	admin.ports = simulatedPorts(v, sshPass)
	backend := httptest.NewTLSServer(fixtureWebDAV())
	defer backend.Close()
	t.Setenv("WEBDAV_PORT", "18445")
	admin.dav = newDAV(v, admin.ports, certs)
	admin.dav.target = backend.Listener.Addr().String()
	defer admin.dav.replace(nil)
	web := httptest.NewServer(http.HandlerFunc(serviceSite))
	defer web.Close()
	admin.services = newServiceHub(v, admin.ports, certs, admin.dav, nil)
	admin.connectManagement()
	defer admin.services.close()
	loopbackServices(admin.services, f, admin.dav.target, web.Listener.Addr().String())
	pair, fp := localCertificate(v, "127.0.0.1")
	srv := tlsService(admin, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}, time.Minute)
	shared := admin.services.handler(admin.withApps(s.syncHandler(log)))
	// The browser creates the route through the console. Redirect its first
	// dial to the same loopback NAS used for inspection, before any traffic.
	var bindDAV sync.Once
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS.ServerName == "webdav.example.test" {
			bindDAV.Do(func() {
				service := admin.services.active.Load().routes[r.TLS.ServerName]
				service.dav.route.Load().transport.DialContext = loopDial(backend.Listener.Addr().String())
			})
		}
		shared.ServeHTTP(w, r)
	})
	syncSrv := tlsService(handler, &tls.Config{GetCertificate: admin.services.get, MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true}, time.Minute)
	defer srv.Close()
	defer syncSrv.Close()
	go srv.ServeTLS(local, "", "")
	go syncSrv.ServeTLS(pub, "", "")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	backupDone := make(chan struct{})
	go func() { defer close(backupDone); admin.backups.run(ctx) }()
	defer func() { cancel(); <-backupDone }()
	go certs.run(ctx)
	stopServices := serveServiceHub(t, admin)
	defer stopServices()
	args, err := json.Marshal(M{"url": "https://" + local.Addr().String(), "code": code, "port": port,
		"fingerprint": fp, "routerPin": fixturePin, "routerPass": sshPass,
		"lanPEM": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})),
		"ca":     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.root.Raw}))})
	must(err)
	must(atomicFile(filepath.Join(dir, "fixture.json"), args))
	for end := time.Now().Add(5 * time.Minute); time.Now().Before(end); time.Sleep(150 * time.Millisecond) {
		if _, err = os.Stat(filepath.Join(dir, "stop")); err == nil {
			return
		}
	}
	t.Fatal("browser timeout")
}
