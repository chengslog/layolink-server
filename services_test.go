package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

// Simulate ordinary private-LAN upstreams without dialing the LAN, the router,
// a DNS provider or any public port. This helper only exists in the test binary.
func loopbackServices(h *serviceHub, f *fixtureCA, dav, site string) {
	f.mu.Lock()
	f.aliases = map[string]string{"reserved": "other.example.test", "manual": fakeDomain}
	f.mu.Unlock()
	h.lookup = func(ctx context.Context, host string) (string, error) {
		if host == "manual.example.test." {
			return fakeDomain + ".", nil
		}
		return "", errors.New("no alias")
	}
	h.inspect = func(ctx context.Context, r forwardSpec, public, pin string) (string, time.Time, int) {
		target := site
		// Also serve the browser's ordinary HTTPS :9443 HEAD from this
		// loopback-only TLS fixture, which challenges anonymous users.
		if r.Kind == "webdav" || r.Scheme == "https" && r.Port == 9443 {
			target = dav
		}
		ip, p, err := net.SplitHostPort(target)
		must(err)
		if ip != "127.0.0.1" {
			panic("non-loopback test")
		}
		r.IP = ip
		r.Port, err = strconv.Atoi(p)
		must(err)
		return h.inspectTarget(ctx, r, public, pin)
	}
}

func loopDial(target string) func(context.Context, string, string) (net.Conn, error) {
	if !strings.HasPrefix(target, "127.0.0.1:") {
		panic("loopback only")
	}
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: time.Second}
		return d.DialContext(ctx, "tcp4", target)
	}
}

func serviceSite(w http.ResponseWriter, r *http.Request) {
	if r.Method == "HEAD" {
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Host != "photos.example.test:18443" || r.Header.Get("X-Forwarded-Host") != r.Host || r.Header.Get("X-Forwarded-Proto") != "https" ||
		r.Header.Get("X-Forwarded-For") == "192.168.7.1" || strings.Contains(r.Header.Get("Cookie"), cookieName) || r.Header.Get("X-Real-IP") != "" || r.Header.Get("X-CSRF") != "" || r.Header.Get("X-LayoLink") != "" {
		w.WriteHeader(418)
		return
	}
	switch r.URL.Path {
	case "/outside":
		w.Header().Set("Location", "http://192.168.7.1/")
		w.WriteHeader(302)
	case "/inside":
		w.Header().Set("Location", "http://192.168.7.21:8888/path?a=%23")
		w.WriteHeader(302)
	case "/login":
		if r.Method != "POST" || r.FormValue("user") != "fixture" {
			w.WriteHeader(401)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "photos_session", Value: "isolated", Domain: "example.test", Path: "/", HttpOnly: true})
		http.Redirect(w, r, "/private", http.StatusSeeOther)
	case "/private":
		if cookie, err := r.Cookie("photos_session"); err != nil || cookie.Value != "isolated" {
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, "album")
	case "/ws":
		websocket.Handler(func(conn *websocket.Conn) {
			_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
			for {
				var s string
				if websocket.Message.Receive(conn, &s) != nil || websocket.Message.Send(conn, s) != nil {
					return
				}
			}
		}).ServeHTTP(w, r)
	default:
		w.Header().Set("Set-Cookie", "sid=s1; Domain=example.test; Path=/; HttpOnly")
		w.Header().Add("Set-Cookie", cookieName+"=clobber; Path=/")
		w.Header().Add("Set-Cookie", remoteCookie+"=clobber; Path=/")
		w.Header().Add("Set-Cookie", challengeCookie+"=clobber; Path=/")
		w.Header().Set("Alt-Svc", "h3=\":443\"")
		fmt.Fprint(w, r.URL.RequestURI()+";"+r.Header.Get("Cookie")+";"+r.Header.Get("Range"))
	}
}

type serviceAPI func(string, M, string) M

func serviceLogin(t *testing.T, c *console) serviceAPI {
	w := httptest.NewRecorder()
	c.mu.Lock()
	csrf := c.issueSession(w)
	c.mu.Unlock()
	cookie := w.Result().Cookies()[0]
	return func(cmd string, b M, expected string) M {
		t.Helper()
		b = maps.Clone(b)
		if cmd == "services" && b["revision"] == nil {
			b["revision"] = c.services.active.Load().book.Revision
		}
		req := httptest.NewRequest("POST", "https://"+c.host+"/api/"+cmd, strings.NewReader(encode(b)))
		req.RemoteAddr = "192.168.7.13:3345"
		req.Header.Set("Origin", "https://"+c.host)
		req.Header.Set("X-LayoLink", "1")
		req.Header.Set("X-CSRF", csrf)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		c.ServeHTTP(rr, req)
		res := parse(rr.Body.String())
		if str(res["error"]) != expected || (expected == "" && rr.Code != 200) || (expected == "route_port" && rr.Code != 422) {
			t.Fatalf("%s/%v got %d %q want %q", cmd, b["operation"], rr.Code, str(res["error"]), expected)
		}
		for _, s := range []string{fakeConfig.Secret, fakeConfig.ID, csrf, cookie.Value, "DO-NOT-ECHO"} {
			if strings.Contains(rr.Body.String(), s) {
				t.Fatal("secret in service API")
			}
		}
		return res
	}
}

func serviceDemo(t *testing.T) (*console, *fixtureCA, serviceAPI, string, string) {
	t.Helper()
	t.Setenv("HTTPS_PORT", "18443")
	t.Setenv("WEBDAV_PORT", "")
	d := t.TempDir()
	v := newVault(filepath.Join(d, "state"))
	must(v.save("dns", fakeConfig))
	certs, f := simulated(t, v, &activity{})
	certs.init()
	if !certs.check(t.Context(), fakeConfig) {
		t.Fatal("primary certificate")
	}
	certs.finish(true)
	db := newTestStore(t, filepath.Join(d, "data"))
	c, _ := newConsole("192.168.7.21:18444", db, v, certs, false)
	c.ports = simulatedPorts(v, "unused")
	c.services = newServiceHub(v, c.ports, certs, c.dav, nil)
	c.connectManagement()
	t.Cleanup(c.services.close)
	backend := httptest.NewTLSServer(fixtureWebDAV())
	t.Cleanup(backend.Close)
	web := httptest.NewServer(http.HandlerFunc(serviceSite))
	t.Cleanup(web.Close)
	dav, site := backend.Listener.Addr().String(), web.Listener.Addr().String()
	loopbackServices(c.services, f, dav, site)
	return c, f, serviceLogin(t, c), dav, site
}

func draftRule(label string) M {
	if label == "webdav" {
		return M{"operation": "inspect", "name": "绿联 WebDAV", "subdomain": label, "kind": "webdav", "scheme": "https", "ip": "192.168.7.21", "port": 5006}
	}
	return M{"operation": "inspect", "name": "相册", "subdomain": label, "kind": "web", "scheme": "http", "ip": "192.168.7.21", "port": 8888, "websocket": true}
}
func approveRule(p M) M {
	return M{"operation": "apply", "ticket": p["ticket"], "confirmed": true, "plainConfirmed": true}
}

func TestServicePortReasons(t *testing.T) {
	c, f, api, _, _ := serviceDemo(t)
	h := c.services
	c.host, c.ports.nas = "192.168.7.21:18444", "192.168.7.21"
	h.inspect = func(context.Context, forwardSpec, string, string) (string, time.Time, int) {
		t.Fatal("rejected target reached the network")
		return "", time.Time{}, 0
	}
	r := M{"operation": "inspect", "name": "管理端", "subdomain": "admin", "kind": "web", "scheme": "https",
		"ip": c.ports.nas, "port": 18444, "websocket": false, "manualDNS": false}
	wantReason := func(port any, reason string) {
		t.Helper()
		r["port"] = port
		if got := api("services", r, "route_port"); got["reason"] != reason || got["ticket"] != nil {
			t.Fatalf("%v/%v/%v: got %v, want %s", r["kind"], r["scheme"], port, got, reason)
		}
	}
	wantReason(18444, "admin")
	r["ip"] = "192.168.7.25" // Management ports are reserved across the subnet.
	wantReason(18444, "admin")
	for _, p := range []any{nil, "", "18444", true, -1, 0, 1.5, 65536, 4294967376} {
		wantReason(p, "invalid")
	}
	for _, p := range []int{1, 22, 1023} {
		wantReason(p, "restricted")
	}
	wantReason(80, "protocol")
	r["scheme"] = "http"
	wantReason(443, "protocol")
	r["scheme"] = "https"
	c.ports.adminPort, c.ports.syncPort, c.ports.davLocalPort, h.legacyPort = 28444, 28443, 15006, 28445
	rules := obj(obj(api("status", M{}, "")["services"])["portRules"])
	if rules["0"] != nil || rules["80"] != "http" || rules["443"] != "https" || rules["8888"] != nil {
		t.Fatalf("unexpected port rules: %v", rules)
	}
	for reason, ports := range map[string][]int{
		"admin": {18444, 28444}, "sync": {18443, 28443}, "webdav": {5006, 15006},
		"reserved": {8443, 8445, 18445, 28445},
		"risk":     {2049, 2375, 2376, 3306, 3389, 5000, 5001, 5005, 5432, 5900, 6379, 9443, 9999},
	} {
		for _, port := range ports {
			if rules[strconv.Itoa(port)] != reason {
				t.Fatalf("missing status rule for %d: %v", port, rules)
			}
			wantReason(port, reason)
		}
	}
	r["kind"] = "webdav"
	wantReason(28444, "admin")
	wantReason(18444, "admin")
	wantReason(80, "protocol")
	r["scheme"] = "http"
	api("services", r, "route_kind")
	if h.pending != nil || f.aliasAdds != 0 || len(h.active.Load().routes) != 0 {
		t.Fatal("rejected input created a preview, CNAME or route")
	}
}

func TestServicePortPreviewAndApply(t *testing.T) {
	c, f, api, dav, site := serviceDemo(t)
	h := c.services
	secure := httptest.NewTLSServer(http.HandlerFunc(serviceSite))
	defer secure.Close()
	c.ports.davLocalPort = 15006
	for i, tc := range []struct {
		port         int
		scheme, kind string
	}{
		{80, "http", "web"}, {443, "https", "web"}, {1024, "http", "web"}, {65535, "https", "web"},
		{8080, "https", "web"}, {5006, "https", "webdav"}, {15006, "https", "webdav"},
	} {
		target := site
		if tc.scheme == "https" {
			target = secure.Listener.Addr().String()
		}
		loopbackServices(h, f, dav, target)
		r := draftRule(fmt.Sprintf("service-%d", tc.port))
		r["scheme"], r["kind"], r["port"], r["websocket"] = tc.scheme, tc.kind, tc.port, false
		p := api("services", r, "")
		if f.aliasAdds != i || len(h.active.Load().routes) != i || obj(p["spec"])["port"] != float64(tc.port) {
			t.Fatalf("incorrect preview or premature write for %d", tc.port)
		}
		res := api("services", approveRule(p), "")
		active := h.active.Load().routes[str(res["domain"])]
		if f.aliasAdds != i+1 || active == nil || !active.usable() || active.spec.Port != tc.port || active.spec.Scheme != tc.scheme {
			t.Fatalf("incorrect activation for %d", tc.port)
		}
	}
}

func TestServicePortRecheckedOnApplyAndRestore(t *testing.T) {
	c, f, api, _, _ := serviceDemo(t)
	h := c.services
	p := api("services", draftRule("photos"), "")
	r := h.pending.rule
	c.ports.adminPort = r.Port // Simulate a stricter policy after preview.
	h.inspect = func(context.Context, forwardSpec, string, string) (string, time.Time, int) {
		t.Fatal("protected target was probed")
		return "", time.Time{}, 0
	}
	if got := api("services", approveRule(p), "route_port"); got["reason"] != "admin" {
		t.Fatalf("unexpected apply rejection: %v", got)
	}
	b := forwardBook{NAS: c.ports.nas, Revision: "fixture", Base: fakeDomain, PublicPort: h.publicPort, Rules: []forwardSpec{r}}
	if h.restore(b) || len(h.active.Load().routes) != 0 || f.aliasAdds != 0 || h.v.exists(serviceFile) {
		t.Fatal("protected target was restored, published or persisted")
	}
}

func TestServiceLiveHTTPAndHTTPSPorts(t *testing.T) {
	c, f, api, _, _ := serviceDemo(t)
	h := c.services
	// Keep the actual listener port selected by the caller. Only substitute
	// the private test IP with loopback, after the normal target policy.
	h.inspect = func(ctx context.Context, r forwardSpec, public, pin string) (string, time.Time, int) {
		r.IP = "127.0.0.1"
		return h.inspectTarget(ctx, r, public, pin)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != "HEAD" {
			t.Error("unexpected upstream request")
		}
		w.WriteHeader(http.StatusNoContent)
	})
	plain, secure := httptest.NewServer(handler), httptest.NewTLSServer(handler)
	defer plain.Close()
	defer secure.Close()
	r := draftRule("site")
	r["port"], r["scheme"] = plain.Listener.Addr().(*net.TCPAddr).Port, "https"
	if res := api("services", r, "route_offline"); res["reason"] != "http_response" || h.pending != nil {
		t.Fatalf("expected an explicit protocol failure without downgrade, got %v", res)
	}
	r["scheme"] = "http"
	p := api("services", r, "")
	plain.Close()
	if res := api("services", approveRule(p), "route_offline"); res["reason"] != nil {
		t.Fatal("connection failure misreported as protocol mismatch")
	}
	if f.aliasAdds != 0 || len(h.active.Load().routes) != 0 {
		t.Fatal("unavailable service published after preview")
	}
	r["port"], r["scheme"] = secure.Listener.Addr().(*net.TCPAddr).Port, "https"
	p = api("services", r, "")
	if p["status"] != float64(http.StatusNoContent) || len(str(obj(p["spec"])["fingerprint"])) != 64 {
		t.Fatal("missing HTTPS probe or fingerprint")
	}
	api("services", approveRule(p), "")
	if f.aliasAdds != 1 || len(h.active.Load().routes) != 1 {
		t.Fatal("HTTPS service not activated")
	}
}

func TestServiceApprovals(t *testing.T) {
	c, f, api, _, _ := serviceDemo(t)
	h := c.services
	for k, v := range map[string]any{"subdomain": "sync", "ip": "192.168.7.1", "port": 18444, "name": "", "kind": "raw", "scheme": "tcp"} {
		r := draftRule("photos")
		r[k] = v
		want := map[string]string{"subdomain": "route_domain", "ip": "route_target", "port": "route_port", "name": "route_name", "kind": "route_kind", "scheme": "route_kind"}
		api("services", r, want[k])
	}
	for _, ip := range []string{"127.0.0.1", "192.168.8.21", "192.168.7.0", "192.168.7.255", "::ffff:192.168.7.21", "169.254.169.254", "router.local", "192.168.7.21:80", "192.168.7.21/path"} {
		r := draftRule("photos")
		r["ip"] = ip
		api("services", r, "route_target")
	}
	for _, port := range []int{0, 22, 443, 5000, 5001, 5005, 5006, 8443, 8445, 18443, 18444, 18445, 65536} {
		r := draftRule("photos")
		r["port"] = port
		api("services", r, "route_port")
	}
	for _, label := range []string{"a.b", "*.example.test", "-bad", "user/name", "sync:18443", "sync", "", strings.Repeat("a", 64)} {
		api("services", draftRule(label), "route_domain")
	}
	api("services", draftRule("reserved"), "route_conflict")
	f.mode("lookup", false)
	api("services", draftRule("photos"), "route_permission")
	f.mode("", false)
	r := draftRule("photos")
	r["manualDNS"] = true
	api("services", r, "route_manual")
	r["subdomain"] = "manual"
	p := api("services", r, "")
	if p["dns"] != "manual" {
		t.Fatal("manual DNS verification")
	}
	r = draftRule("photos")
	p = api("services", r, "")
	a := approveRule(p)
	if p["dns"] != "add" || p["public"] != "photos.example.test:18443" || f.aliasAdds != 0 || len(h.active.Load().book.Rules) != 0 {
		t.Fatal("inspect must be read-only")
	}
	serviceLogin(t, c)("services", a, "route_stale")
	a["port"] = 18181
	api("services", a, "invalid")
	delete(a, "port")
	a["plainConfirmed"] = false
	api("services", a, "confirm")
	a["plainConfirmed"] = true
	a["confirmed"] = false
	api("services", a, "confirm")
	a["confirmed"] = true
	f.mu.Lock()
	f.aliases["photos"] = "other.example.test"
	f.mu.Unlock()
	api("services", a, "route_conflict")
	f.mu.Lock()
	delete(f.aliases, "photos")
	f.mu.Unlock()
	h.pending.expires = time.Now().Add(-time.Second)
	api("services", a, "route_stale")
	p = api("services", r, "")
	a = approveRule(p)
	api("services", a, "")
	api("services", a, "route_stale")
	api("services", r, "route_duplicate")
	api("configure", M{"domain": "another.example.test", "zone": fakeZone, "wait": 180, "accepted": true}, "route_base")
	if f.aliasAdds != 1 || f.unexpected != "" {
		t.Fatal("unexpected CNAME operation", f.unexpected)
	}
	c.ports.book.Fingerprint = fixturePin
	api("ports", M{"operation": "open", "name": "相册", "protocol": "tcp", "port": 8888, "revision": "", "sshPassword": "unused", "confirmed": true}, "route_private")
	c.ports.book.Rules = []serviceRule{{servicePort{"tcp", 8123}, "other", "open"}}
	r = draftRule("other")
	r["port"] = 8123
	api("services", r, "route_exposed")
	api("services", M{"operation": "remove", "domain": "photos.example.test", "confirmed": true}, "route_stale")
	api("services", M{"operation": "disable", "domain": "photos.example.test", "confirmed": true}, "")
	api("services", M{"operation": "remove", "domain": "photos.example.test", "confirmed": true}, "")
	if len(h.active.Load().book.Rules) != 0 || f.aliases["photos"] != fakeDomain {
		t.Fatal("removing a rule must leave DNS intact")
	}
	api("status", M{}, "")
	f.assert(t, 1, 1, 1)
}

func awaitService(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(12 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for isolated service")
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func serveServiceHub(t *testing.T, c *console) func() {
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); c.services.run(ctx) }()
	return func() { stop(); <-done }
}

func TestServiceSharedTLS(t *testing.T) {
	c, f, api, dav, site := serviceDemo(t)
	h := c.services
	const web = "photos.example.test"
	const files = "webdav.example.test"
	for _, label := range []string{"webdav", "photos"} {
		p := api("services", draftRule(label), "")
		api("services", approveRule(p), "")
	}
	snap := h.active.Load()
	d := snap.routes[files]
	x := snap.routes[web]
	d.dav.route.Load().transport.DialContext = loopDial(dav)
	x.web.transport.DialContext = loopDial(site)
	stop := serveServiceHub(t, c)
	defer stop()
	awaitService(t, func() bool {
		return d.cert.active.Load().valid() && x.cert.active.Load().valid() && x.cert.status()["busy"] == false
	})
	f.assert(t, 3, 3, 3)
	if d.cert.active.Load().domain != files || x.cert.active.Load().domain != web {
		t.Fatal("wrong certificate")
	}
	encrypted, err := os.ReadFile(filepath.Join(c.v.dir, serviceFile))
	must(err)
	for _, p := range []string{files, web, d.spec.IP, d.spec.Fingerprint, fakeConfig.ID, fakeConfig.Secret} {
		if strings.Contains(string(encrypted), p) {
			t.Fatal("cleartext forwarding document")
		}
	}
	// Exercise IPv6 in front of real IPv4 HTTP and WebDAV endpoints.
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal("local IPv6 listener:", err)
	}
	addr := listener.Addr().String()
	server := tlsService(h.handler(c.s.syncHandler(c.log)), &tls.Config{GetCertificate: h.get, MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true}, time.Minute)
	server.ErrorLog = log.New(io.Discard, "", 0)
	go server.ServeTLS(listener, "", "")
	defer server.Close()
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: f.roots()}, DialContext: func(ctx context.Context, n, a string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp6", addr)
	}}
	defer tr.CloseIdleConnections()
	call := func(domain, method, path, body string, hdr map[string]string, expected int) (http.Header, string) {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, "https://"+domain+":18443"+path, strings.NewReader(body))
		must(err)
		if domain == files {
			r.SetBasicAuth("client", "fixture-only")
		}
		for k, v := range hdr {
			if k == "Host" {
				r.Host = v
			} else {
				r.Header.Set(k, v)
			}
		}
		res, err := tr.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		must(err)
		if res.StatusCode != expected || res.TLS.PeerCertificates[0].DNSNames[0] != domain {
			t.Fatalf("%s %s: %d, want %d", domain, path, res.StatusCode, expected)
		}
		return res.Header, string(b)
	}
	_, health := call(fakeDomain, "GET", "/health", "", nil, 200)
	if !strings.Contains(health, "true") {
		t.Fatal("health")
	}
	call(fakeDomain, "GET", "/api/session", "", nil, 404)
	call(fakeDomain, "GET", "/health", "", map[string]string{"Host": web + ":18443"}, 421)
	call(web, "GET", "/", "", map[string]string{"Host": fakeDomain + ":18443"}, 421)
	call(web, "GET", "/", "", map[string]string{"Host": web + ":18444"}, 421)
	call(files, "PROPFIND", "/", "", map[string]string{"Depth": "0"}, 207)
	call(files, "PUT", "/sample.txt", "file-123", nil, 201)
	call(files, "MOVE", "/sample.txt", "", map[string]string{"Destination": "https://" + files + ":18443/new.txt"}, 201)
	_, file := call(files, "GET", "/new.txt", "", nil, 200)
	if file != "file-123" {
		t.Fatal("bad DAV bytes")
	}
	call(files, "COPY", "/new.txt", "", map[string]string{"Destination": "https://" + files + ":18443/copy.txt"}, 201)
	_, copied := call(files, "GET", "/copy.txt", "", nil, 200)
	if copied != file {
		t.Fatal("copy did not preserve contents")
	}
	// Stop the upload halfway through. An authenticated sync request must
	// complete while the browser is still writing to the other domain.
	uploadCtx, cancelUpload := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancelUpload()
	rd, wr := io.Pipe()
	defer wr.Close()
	defer rd.Close()
	chunk := strings.Repeat("0123456789abcdef", 1<<18)
	req, err := http.NewRequestWithContext(uploadCtx, "PUT", "https://"+files+":18443/large.bin", rd)
	must(err)
	req.ContentLength = int64(2 * len(chunk))
	req.SetBasicAuth("client", "fixture-only")
	upload := make(chan error, 1)
	go func() {
		res, err := tr.RoundTrip(req)
		if err == nil {
			res.Body.Close()
			if res.StatusCode != 201 {
				err = fmt.Errorf("upload status %d", res.StatusCode)
			}
		}
		rd.CloseWithError(err)
		upload <- err
	}()
	if _, err := io.WriteString(wr, chunk); err != nil {
		t.Fatal(err)
	}
	token := str(api("register", M{"id": "share-sync", "role": "writer"}, "")["token"])
	_, initBody := call(fakeDomain, "POST", "/v1/init", "{}", map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + token}, 200)
	if str(parse(initBody)["device"]) != "share-sync" {
		t.Fatal("sync not available during upload")
	}
	if _, err := io.WriteString(wr, chunk); err != nil {
		t.Fatal(err)
	}
	wr.Close()
	if err := <-upload; err != nil {
		t.Fatal(err)
	}
	_, large := call(files, "GET", "/large.bin", "", nil, 200)
	if large != chunk+chunk {
		t.Fatal("incomplete concurrent upload")
	}
	call(files, "MOVE", "/new.txt", "", map[string]string{"Destination": "https://" + web + ":18443/new.txt"}, 403)
	call(web, "GET", "/", "", map[string]string{"Authorization": "Bearer " + strings.Repeat("a", 64)}, 403)
	call(web, "GET", "/", "", map[string]string{"Origin": "https://" + files + ":18443"}, 403)
	call(web, "GET", "/", "", map[string]string{"Connection": "Upgrade", "Upgrade": "h2c"}, 403)
	call(web, "GET", "/outside", "", nil, 502)
	header, _ := call(web, "GET", "/inside", "", nil, 302)
	if header.Get("Location") != "https://"+web+":18443/path?a=%23" {
		t.Fatal("location")
	}
	// Follow a real POST -> 303 -> authenticated GET. A server asking for a
	// zone-wide cookie must not be able to share the session with its siblings.
	call(web, "GET", "/private", "", nil, 401)
	jar, err := cookiejar.New(nil)
	must(err)
	client := http.Client{Transport: tr, Jar: jar, Timeout: 5 * time.Second}
	res, err := client.PostForm("https://"+web+":18443/login", url.Values{"user": {"fixture"}})
	if err != nil {
		t.Fatal(err)
	}
	sessionBody, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil || res.StatusCode != 200 || string(sessionBody) != "album" {
		t.Fatal("forwarded login")
	}
	for _, dst := range []string{"https://" + fakeDomain + ":18443/", "https://" + files + ":18443/", "http://" + web + ":18443/"} {
		u, err := url.Parse(dst)
		must(err)
		if len(jar.Cookies(u)) != 0 {
			t.Fatal("cookie scope escaped domain or scheme")
		}
	}
	header, body := call(web, "GET", "/album?a=%23", "", map[string]string{"Range": "bytes=0-12", "Cookie": cookieName + "=secret; " + remoteCookie + "=secret; " + challengeCookie + "=secret; sid=s1", "X-CSRF": "hidden", "X-Forwarded-For": "192.168.7.1", "X-Real-IP": "192.168.7.21"}, 200)
	if body != "/album?a=%23;sid=s1;bytes=0-12" || len(header.Values("Set-Cookie")) != 1 || strings.Contains(header.Get("Set-Cookie"), "Domain") || !strings.Contains(header.Get("Set-Cookie"), "Secure") || header.Get("Alt-Svc") != "" {
		t.Fatal("headers or cookies", body, header)
	}
	for _, domain := range []string{"", "unknown.example.test"} {
		if conn, e := tls.Dial("tcp", addr, &tls.Config{RootCAs: f.roots(), ServerName: domain}); e == nil {
			conn.Close()
			t.Fatal("unknown SNI allowed")
		}
	}
	// Confirm roundtrip restart reloads both immutable routes and encrypted
	// certificates. Reload must not trigger a new order or reset the DNS journal.
	restored := newServiceHub(c.v, c.ports, c.certs, c.dav, nil)
	defer restored.close()
	for _, domain := range []string{files, web} {
		s := restored.active.Load().routes[domain]
		if restored.broken || s == nil || !s.usable() || !s.cert.active.Load().valid() {
			t.Fatal("reload", domain)
		}
	}
	f.assert(t, 3, 3, 3)
	// A websocket is a live upgraded connection: disable must also cancel it.
	sock, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: f.roots(), ServerName: web})
	must(err)
	defer sock.Close()
	_ = sock.SetDeadline(time.Now().Add(4 * time.Second))
	config, err := websocket.NewConfig("wss://"+web+":18443/ws", "https://"+web+":18443")
	must(err)
	ws, err := websocket.NewClient(config, sock)
	if err != nil {
		t.Fatal("websocket", err)
	}
	defer ws.Close()
	var echo string
	for _, msg := range []string{"echo", "家庭相册"} {
		must(websocket.Message.Send(ws, msg))
		if err := websocket.Message.Receive(ws, &echo); err != nil || echo != msg {
			t.Fatal("socket data", err)
		}
	}
	api("services", M{"operation": "disable", "domain": web, "confirmed": true}, "")
	if err := websocket.Message.Receive(ws, &echo); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("upgraded stream still live", err)
	}
	call(web, "GET", "/", "", nil, 421) // existing keep-alive may not serve a revoked host
	if _, e := h.get(&tls.ClientHelloInfo{ServerName: web}); e == nil {
		t.Fatal("disabled TLS")
	}
	call(fakeDomain, "GET", "/health", "", nil, 200)
	call(files, "GET", "/new.txt", "", nil, 200)
	r := draftRule("photos")
	r["editing"] = web
	p := api("services", r, "")
	if p["dns"] != "existing" {
		t.Fatal("reuse CNAME")
	}
	api("services", approveRule(p), "")
	f.assert(t, 3, 3, 3)
	if f.aliasAdds != 2 {
		t.Fatal("duplicate DNS write")
	}
	api("status", M{}, "")
}

func TestServiceCleanupAfterDisable(t *testing.T) {
	c, f, api, _, _ := serviceDemo(t)
	h := c.services
	f.mode("delete", false)
	api("services", approveRule(api("services", draftRule("webdav"), "")), "")
	const domain = "webdav.example.test"
	s := h.active.Load().routes[domain]
	stop := serveServiceHub(t, c)
	defer stop()
	awaitService(t, func() bool { return s.cert.active.Load().valid() && s.cert.status()["busy"] == false })
	api("services", M{"operation": "disable", "domain": domain, "confirmed": true}, "")
	remove := M{"operation": "remove", "domain": domain, "confirmed": true}
	api("services", remove, "route_cleanup")
	f.mode("", false)
	api("services", M{"operation": "renew", "domain": domain}, "")
	awaitService(t, func() bool { return !s.cert.pendingTXT() && s.cert.status()["busy"] == false })
	api("services", remove, "")
	f.assert(t, 2, 2, 2)
	if len(h.active.Load().routes) != 0 {
		t.Fatal("route deletion")
	}
}

func TestServiceCertificateRollover(t *testing.T) {
	c, f, api, _, _ := serviceDemo(t)
	h := c.services
	primary := h.primary.active.Load()
	f.mode("", true)
	api("services", approveRule(api("services", draftRule("photos"), "")), "")
	const domain = "photos.example.test"
	r := h.active.Load().routes[domain]
	stop := serveServiceHub(t, c)
	defer stop()
	awaitService(t, func() bool { return r.cert.active.Load().valid() && r.cert.status()["busy"] == false })
	hello := &tls.ClientHelloInfo{ServerName: domain}
	first, err := h.get(hello)
	if err != nil {
		t.Fatal(err)
	}
	f.mode("wrong-name", false)
	api("services", M{"operation": "renew", "domain": domain}, "")
	awaitService(t, func() bool { return r.cert.status()["failed"] == true })
	again, err := h.get(hello)
	if err != nil || again != first || primary != h.primary.active.Load() {
		t.Fatal("renewal failure changed a working certificate")
	}
	f.mode("", false)
	api("services", M{"operation": "renew", "domain": domain}, "")
	awaitService(t, func() bool {
		got, err := h.get(hello)
		return err == nil && got != first && r.cert.status()["busy"] == false
	})
	if primary != h.primary.active.Load() || r.cert.status()["failed"] != false {
		t.Fatal("recovery changed the primary or kept stale failure")
	}
	f.assert(t, 4, 4, 4)
}

func TestServiceHTTPSPin(t *testing.T) {
	h := &serviceHub{}
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "photos.example.test:18443" || r.Method != "HEAD" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected probe")
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer site.Close()
	r := forwardSpec{Kind: "web", Scheme: "https", IP: "127.0.0.1", Port: site.Listener.Addr().(*net.TCPAddr).Port}
	const public = "photos.example.test:18443"
	pin, expires, code := h.inspectTarget(t.Context(), r, public, "")
	if len(pin) != 64 || time.Until(expires) <= 0 || code != 401 {
		t.Fatal("HTTPS identity not captured")
	}
	h.inspectTarget(t.Context(), r, public, pin)
	defer func() {
		p, ok := recover().(problem)
		if !ok || p.data["error"] != "route_pin" {
			t.Fatal("peer changed without confirmation")
		}
	}()
	h.inspectTarget(t.Context(), r, public, strings.Repeat("0", 64))
}
