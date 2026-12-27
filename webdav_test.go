package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"golang.org/x/net/webdav"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// This upstream exists only in the test binary. It binds IPv4, refuses
// anonymous file access and implements real WebDAV filesystem operations.
func fixtureWebDAV() http.Handler {
	h := &webdav.Handler{FileSystem: webdav.NewMemFS(), LockSystem: webdav.NewMemLS()}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "client" || pass != "fixture-only" {
			w.Header().Set("WWW-Authenticate", "Basic realm=\"WebDAV\"")
			w.WriteHeader(401)
			return
		}
		if r.TLS == nil || r.Header.Get("Cookie") != "" || r.Header.Get("Forwarded") != "" || r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-LayoLink") != "" || r.Header.Get("X-CSRF") != "" {
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Set-Cookie", "upstream=private")
		if r.Method == "GET" {
			switch r.URL.Path {
			case "/", "/share/", "/share/中文 空格/", "/file.html", "/download/":
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				if r.URL.Path == "/download/" {
					w.Header().Set("Content-Disposition", "attachment")
				}
				io.WriteString(w, `<title>Index</title><a href="/share/">share</a><a href="/share/中文 空格/">nested</a><script>document.title="unsafe"</script>`)
				return
			}
		}
		h.ServeHTTP(w, r)
	})
}

func TestDAVDisabledAndProfile(t *testing.T) {
	v := newVault(filepath.Join(t.TempDir(), "private"))
	if info, err := os.Stat(v.dir); err != nil || (strictMode && info.Mode().Perm() != 0700) {
		t.Fatal("expected private test directory")
	}
	c := newCertificates(v, &activity{})
	p := newPortControl("192.168.7.21:18444", v)
	t.Setenv("WEBDAV_PORT", "")
	t.Setenv("WEBDAV_NAS_PORT", "")
	d := newDAV(v, p, c)
	if d.issue != "unmapped" || d.route.Load() != nil {
		t.Fatal("opt in required")
	}
	for _, bad := range []string{"8445", "18444", "18443", "9999", "0", "443", "5005", "5006", "18445/tcp", "65536", "018445"} {
		t.Setenv("WEBDAV_PORT", bad)
		if newDAV(v, p, c).issue != "invalid" {
			t.Fatal("invalid public port accepted", bad)
		}
	}
	t.Setenv("WEBDAV_PORT", "18445")
	for _, bad := range []string{"18444", "18443", "9443", "9999", "2049", "22", "18445", "5005", "127.0.0.1:5006", "5006/", "-1"} {
		t.Setenv("WEBDAV_NAS_PORT", bad)
		if newDAV(v, p, c).issue != "invalid" {
			t.Fatal("invalid target accepted", bad)
		}
	}
	t.Setenv("WEBDAV_NAS_PORT", "")
	d = newDAV(v, p, c)
	if d.issue != "" || d.target != "192.168.7.21:5006" || d.status()["enabled"] != false || p.davLocalPort != 5006 {
		t.Fatal("defaults")
	}
	if newDAV(v, newPortControl("8.8.8.8:18444", v), c).issue != "invalid" {
		t.Fatal("non-LAN target")
	}
	must(atomicFile(filepath.Join(v.dir, davFile), []byte("broken")))
	if newDAV(v, p, c).issue != "storage" {
		t.Fatal("corrupt file accepted")
	}
}

func TestDAVRelay(t *testing.T) {
	t.Setenv("WEBDAV_PORT", "18445")
	t.Setenv("WEBDAV_NAS_PORT", "5006")
	v := newVault(filepath.Join(t.TempDir(), "private"))
	a := &activity{}
	certs := newCertificates(v, a)
	c, _ := newConsole("192.168.7.21:18444", newTestStore(t, t.TempDir()), v, certs, false)
	backend := httptest.NewUnstartedServer(fixtureWebDAV())
	backend.Config.ErrorLog = log.New(io.Discard, "", 0)
	backend.StartTLS()
	defer backend.Close()
	d := c.dav
	d.target = backend.Listener.Addr().String()
	defer d.replace(nil)
	w := httptest.NewRecorder()
	csrf := c.issueSession(w)
	cookie := w.Result().Cookies()[0]
	const public = fakeDomain + ":18445"
	action := func(payload M, expected int) M {
		t.Helper()
		req := httptest.NewRequest("POST", "https://"+c.host+"/api/webdav", strings.NewReader(encode(payload)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-LayoLink", "1")
		req.Header.Set("X-CSRF", csrf)
		req.Header.Set("Origin", "https://"+c.host)
		req.RemoteAddr = "192.168.7.22:12345"
		req.AddCookie(cookie)
		w := httptest.NewRecorder()
		c.ServeHTTP(w, req)
		if w.Code != expected {
			t.Fatalf("WebDAV action %s, got %d, want %d (%s)", payload["operation"], w.Code, expected, str(parse(w.Body.String())["error"]))
		}
		return parse(w.Body.String())
	}
	p := M{"operation": "inspect", "public": public, "revision": ""}
	action(p, 409)
	ca := testCA()
	key, raw, err := genKey()
	must(err)
	pair, err := tls.X509KeyPair(ca.sign([]string{fakeDomain}, key.Public(), false), []byte(keyPEM(raw)))
	must(err)
	certs.active.Store(&activeCert{domain: fakeDomain, pair: pair})
	p["target"] = "https://elsewhere.invalid/"
	action(p, 422)
	delete(p, "target")
	fp := str(action(p, 200)["fingerprint"])
	if fp != fmt.Sprintf("%X", sha256.Sum256(backend.Certificate().Raw)) || d.route.Load() != nil || v.exists(davFile) {
		t.Fatal("inspection trusted or saved a certificate")
	}
	p["operation"] = "enable"
	p["fingerprint"] = strings.Repeat("0", 64)
	action(p, 422)
	p["confirmed"] = true
	action(p, 502)
	if d.route.Load() != nil || v.exists(davFile) {
		t.Fatal("incorrect pin accepted")
	}
	p["fingerprint"] = fp
	action(p, 200)
	action(p, 409)
	if d.status()["ready"] != true {
		t.Fatal("route not ready")
	}
	if _, err := d.get(&tls.ClientHelloInfo{ServerName: "invalid.example.test"}); err == nil {
		t.Fatal("wrong SNI")
	}
	var saved davBinding
	must(v.load(davFile, &saved))
	if saved.Fingerprint != fp || saved.Target != d.target || saved.Public != public {
		t.Fatal("persisted route differs")
	}
	if newDAV(v, c.ports, certs).route.Load() != nil {
		t.Fatal("changed target re-enabled")
	}
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal("native IPv6 listener required for acceptance", err)
	}
	srv := tlsService(d, &tls.Config{GetCertificate: d.get, MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true}, time.Minute)
	go srv.ServeTLS(l, "", "")
	defer srv.Close()
	tr := &http.Transport{TLSClientConfig: &tls.Config{ServerName: fakeDomain, RootCAs: ca.roots()}}
	defer tr.CloseIdleConnections()
	var lockToken string
	request := func(method, path string, body []byte, headers map[string]string, want int) []byte {
		t.Helper()
		req, err := http.NewRequest(method, "https://"+l.Addr().String()+path, bytes.NewReader(body))
		must(err)
		req.Host = public
		req.SetBasicAuth("client", "fixture-only")
		req.Header.Set("Cookie", "should-not-forward")
		req.Header.Set("X-CSRF", "should-not-forward")
		req.Header.Set("X-Forwarded-For", "untrusted")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, err := io.ReadAll(resp.Body)
		must(err)
		if resp.StatusCode != want || resp.Header.Get("Set-Cookie") != "" || (want == 401 && !davChallenge(resp.Header)) {
			t.Fatalf("%s %s got %d, want %d", method, path, resp.StatusCode, want)
		}
		if method == "LOCK" && want == 200 {
			lockToken = resp.Header.Get("Lock-Token")
		}
		policy := "default-src 'none'; frame-ancestors 'none'; sandbox"
		if method == "GET" && want == 200 && in(path, "/", "/share/") {
			policy += " allow-same-origin; base-uri 'none'"
		}
		if got := resp.Header.Values("Content-Security-Policy"); len(got) != 1 || got[0] != policy {
			t.Fatalf("%s %s unexpected CSP %q", method, path, got)
		}
		return out
	}
	request("PUT", "/no-login", nil, map[string]string{"Authorization": ""}, 401)
	request("GET", "/no-login", nil, nil, 404)
	request("GET", "/", nil, map[string]string{"Authorization": "Bearer other"}, 401)
	request("OPTIONS", "/", nil, nil, 200)
	request("POST", "/api/login", nil, nil, 405)
	request("GET", "/api/session", nil, nil, 404)
	request("GET", "/health", nil, nil, 404)
	request("GET", "/x", nil, map[string]string{"Origin": "https://somewhere.invalid"}, 403)
	request("GET", "/", nil, nil, 200)
	request("GET", "/share/", nil, map[string]string{"Sec-Fetch-Site": "same-origin"}, 200)
	request("GET", "/file.html", nil, nil, 200)
	request("GET", "/download/", nil, nil, 200)
	for _, method := range []string{"GET", "PUT", "DELETE", "PROPFIND"} {
		request(method, "/share/", nil, map[string]string{"Sec-Fetch-Site": "cross-site"}, 403)
		request(method, "/share/", nil, map[string]string{"Origin": "null"}, 403)
	}
	request("MKCOL", "/files/", nil, nil, 201)
	path := "/files/" + url.PathEscape("资料 100% #.txt")
	blob := bytes.Repeat([]byte("transfer\x00 https://"+d.target+"/"), 70000)
	request("PUT", path, blob, nil, 201)
	if got := request("GET", path, nil, nil, 200); !bytes.Equal(got, blob) {
		t.Fatal("file bytes changed")
	}
	if got := request("GET", path, nil, map[string]string{"Range": "bytes=4-13"}, 206); !bytes.Equal(got, blob[4:14]) {
		t.Fatal("range")
	}
	request("HEAD", path, nil, nil, 200)
	lock := []byte(`<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner>client</D:owner></D:lockinfo>`)
	request("LOCK", path, lock, map[string]string{"Depth": "0", "Content-Type": "application/xml", "Timeout": "Second-600"}, 200)
	if lockToken == "" {
		t.Fatal("missing WebDAV lock token")
	}
	request("PUT", path, nil, nil, 423)
	request("PUT", path, blob, map[string]string{"If": "(" + lockToken + ")"}, 201)
	request("UNLOCK", path, nil, map[string]string{"Lock-Token": lockToken}, 204)
	request("PROPPATCH", path, []byte(`<D:propertyupdate xmlns:D="DAV:" xmlns:N="urn:fixture"><D:set><D:prop><N:note>test</N:note></D:prop></D:set></D:propertyupdate>`), map[string]string{"Content-Type": "application/xml"}, 207)
	list := request("PROPFIND", "/files/", nil, map[string]string{"Depth": "1"}, 207)
	if !bytes.Contains(list, []byte("multistatus")) {
		t.Fatal("missing WebDAV directory listing")
	}
	for _, bad := range []string{"https://elsewhere.invalid/file", "http://" + public + "/file", "https://user@" + public + "/x", "//evil.invalid/file", "https://" + public + "/../x"} {
		request("MOVE", path, nil, map[string]string{"Destination": bad}, 403)
	}
	request("COPY", path, nil, map[string]string{"Destination": "https://" + public + "/files/copy"}, 201)
	request("MOVE", "/files/copy", nil, map[string]string{"Destination": "https://" + public + "/files/moved"}, 201)
	request("DELETE", "/files/moved", nil, nil, 204)
	request("DELETE", path, nil, nil, 204)
	if strings.Contains(encode(c.status()), "fixture-only") {
		t.Fatal("DAV credentials leaked")
	}
	// A successful authenticated route cannot be repurposed as an
	// arbitrary endpoint, and repeated failed logins are bounded.
	for range 8 {
		request("GET", "/files/", nil, map[string]string{"Authorization": "Basic dXNlcjpiYWQ="}, 401)
	}
	request("GET", "/files/", nil, nil, 429)
	active := d.route.Load()
	action(M{"operation": "disable", "revision": saved.Revision, "confirmed": true}, 200)
	if d.status()["enabled"] != false || active.ctx.Err() == nil {
		t.Fatal("route still active")
	}
	request("GET", "/files/", nil, nil, 421)
	if _, err := d.get(&tls.ClientHelloInfo{ServerName: fakeDomain}); err == nil {
		t.Fatal("disabled handshake accepted")
	}
}

func TestDAVProxyBoundaries(t *testing.T) {
	const outside = "dav.example.test:18445"
	const local = "192.168.2.4:5006"
	b := davBinding{Public: outside, Target: local}
	a := newDAVRoute(b)
	defer a.stop()
	for _, path := range []string{"/a/../b", "/a/%2E%2E/b", "/%5C", "//b", "/a%2fb", "/%00", "/x?y=z", "/abc#test"} {
		u, err := url.Parse(path)
		if err == nil && u.Host == "" && davPath(u) {
			t.Fatal("unsafe path", path)
		}
	}
	req := httptest.NewRequest("MOVE", "/files/x", nil)
	req.Header.Set("If", "<https://"+outside+"/before> (<opaquelocktoken:uuid>)")
	req.Header.Set("Destination", "https://"+outside+"/after")
	if !a.prepare(req) || !strings.Contains(req.Header.Get("If"), local) || req.Header.Get("Destination") != "https://"+local+"/after" {
		t.Fatal("lock or destination")
	}
	req = httptest.NewRequest("PUT", "/a", nil)
	req.Header.Set("If", "<https://elsewhere.test/x> (<urn:uuid:123>)")
	if a.prepare(req) {
		t.Fatal("cross-host If")
	}
	old := "https://" + local + "/"
	meta := strings.Repeat("A", 32768-5) + old + "data" + old
	r := &http.Response{Header: make(http.Header), Body: io.NopCloser(strings.NewReader(meta)), StatusCode: 207}
	r.Header.Set("Location", old+"folder/")
	r.Header.Set("Set-Cookie", "internal")
	if a.response(r) != nil || r.Header.Get("Location") != "https://"+outside+"/folder/" || r.Header.Get("Set-Cookie") != "" {
		t.Fatal("response policy")
	}
	result, err := io.ReadAll(r.Body)
	must(err)
	if string(result) != strings.ReplaceAll(meta, local, outside) {
		t.Fatal("chunk split in multistatus")
	}
	r.Header.Set("Location", "https://somewhere.invalid/")
	if a.response(r) == nil {
		t.Fatal("foreign redirect allowed")
	}
	for i := 0; i < 8; i++ {
		a.throttle("client", true)
	}
	if !a.throttle("client", false) || a.throttle("other", false) {
		t.Fatal("per-source rate limit")
	}
}

func TestDAVRejectsChangedPeerBeforeCredentials(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	defer s.Close()
	tr := davTransport(s.Listener.Addr().String(), strings.Repeat("0", 64))
	defer tr.CloseIdleConnections()
	req, _ := http.NewRequest("GET", s.URL, nil)
	req.SetBasicAuth("client", "fixture-only")
	if _, err := tr.RoundTrip(req); err == nil || calls.Load() != 0 {
		t.Fatal("untrusted TLS upstream received request")
	}
}
