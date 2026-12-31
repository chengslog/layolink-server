package main

import (
	"crypto/tls"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const remoteTestName = "console.example.test"
const remoteTestHost = remoteTestName + ":20443"

func remoteDemo(t *testing.T) (*console, *fixtureCA, serviceAPI, string) {
	t.Helper()
	c, f, _, _, _ := serviceDemo(t)
	// A non-default port must be taken from this installation.
	t.Setenv("HTTPS_PORT", "20443")
	c.ports.syncPort = 20443
	c.services.publicPort = "20443"
	password := secret(24)
	c.setPassword(password)
	return c, f, serviceLogin(t, c), password
}
func configureRemote(t *testing.T, c *console, api serviceAPI, password string) {
	t.Helper()
	p := api("remote", M{"operation": "preview", "subdomain": "console", "password": password}, "")
	if p["public"] != remoteTestHost {
		t.Fatal("public port")
	}
	api("remote", M{"operation": "enable", "ticket": p["ticket"], "confirmed": true}, "")
	s := c.services.management.Load()
	if s == nil || !s.usable() || s.dav != nil || s.web != nil || len(c.services.active.Load().book.Rules) != 0 {
		t.Fatal("remote mux separation")
	}
}
func issueRemote(t *testing.T, c *console, api serviceAPI, password string) {
	t.Helper()
	configureRemote(t, c, api, password)
	stop := serveServiceHub(t, c)
	defer stop()
	s := c.services.management.Load()
	awaitService(t, func() bool { return s.cert.active.Load().valid() && s.cert.status()["busy"] == false })
}

func TestRemotePreviewAndReservation(t *testing.T) {
	c, f, api, password := remoteDemo(t)
	h := c.services
	info := api("status", M{}, "")["remote"].(M)
	if info["enabled"] != false || info["domain"] != "" || c.user.Remote != nil || h.management.Load() != nil {
		t.Fatal("default must be off")
	}
	preview := func(name, err string) M {
		return api("remote", M{"operation": "preview", "subdomain": name, "password": password}, err)
	}
	api("remote", M{"operation": "preview", "subdomain": "console", "password": "no"}, "credentials")
	for _, label := range []string{"sync", "a.b", "*", "invalid/", "", strings.Repeat("a", 64)} {
		preview(label, "route_domain")
	}
	preview("reserved", "route_conflict")
	f.mode("lookup", false)
	preview("console", "route_permission")
	f.mode("", false)
	p := preview(" Console ", "")
	if p["public"] != remoteTestHost || p["dns"] != "add" || f.aliasAdds != 0 || c.user.Remote != nil || h.management.Load() != nil {
		t.Fatal("preview changed state")
	}
	apply := M{"operation": "enable", "ticket": p["ticket"], "confirmed": true}
	serviceLogin(t, c)("remote", apply, "remote_stale")
	apply["confirmed"] = false
	api("remote", apply, "confirm")
	apply["confirmed"] = true
	f.mode("alias-denied", false)
	api("remote", apply, "route_permission")
	if h.management.Load() != nil || c.user.Remote != nil || f.aliasAdds != 0 {
		t.Fatal("CNAME failure left a reachable endpoint")
	}
	f.mode("", false)
	f.aliases["console"] = "occupied.example.test"
	api("remote", apply, "route_conflict")
	f.aliases["console"] = fakeDomain
	api("remote", apply, "remote_stale")
	p = preview("console", "")
	if p["dns"] != "existing" {
		t.Fatal("alias reuse")
	}
	apply["ticket"] = p["ticket"]
	c.remote.preview.expires = time.Now().Add(-time.Second)
	api("remote", apply, "remote_stale")
	apply["ticket"] = preview("console", "")["ticket"]
	api("remote", apply, "")
	api("remote", apply, "remote_stale")
	if f.aliasAdds != 0 || f.aliases["reserved"] != "other.example.test" {
		t.Fatal("alias replaced")
	}
	api("remote", M{"operation": "pair", "name": "test", "password": password}, "remote_not_ready")
	api("services", draftRule("console"), "remote_reserved")
	api("configure", M{"domain": "other.example.test", "zone": fakeZone}, "route_base")
	api("remote", M{"operation": "disable", "confirmed": true}, "")
	api("remote", M{"operation": "forget", "password": password, "confirmed": true}, "")
	api("services", draftRule("console"), "remote_reserved")
	api("configure", M{"domain": remoteTestName, "zone": fakeZone}, "remote_reserved")
	r := api("services", draftRule("photos"), "")
	api("services", approveRule(r), "")
	preview("photos", "remote_reserved")
	api("services", M{"operation": "disable", "domain": "photos.example.test", "confirmed": true}, "")
	api("services", M{"operation": "remove", "domain": "photos.example.test", "confirmed": true}, "")
	preview("photos", "remote_reserved")
	if h.management.Load() != nil || h.active.Load().book.Management != "" {
		t.Fatal("reservation not released")
	}
	f.assert(t, 1, 1, 1)
}

func TestRemoteCertificateLifecycle(t *testing.T) {
	c, f, api, password := remoteDemo(t)
	h := c.services
	primary := c.certs.active.Load()
	f.mode("wrong-name", false)
	configureRemote(t, c, api, password)
	stop := serveServiceHub(t, c)
	defer stop()
	s := h.management.Load()
	awaitService(t, func() bool { return s.cert.status()["failed"] == true })
	hello := &tls.ClientHelloInfo{ServerName: remoteTestName, SupportedVersions: []uint16{tls.VersionTLS13}}
	if _, err := h.get(hello); err == nil || c.certs.active.Load() != primary {
		t.Fatal("bad certificate served or primary touched")
	}
	f.mode("", false)
	api("remote", M{"operation": "retry"}, "")
	awaitService(t, func() bool { return s.cert.active.Load().valid() && s.cert.status()["busy"] == false })
	first, err := h.get(hello)
	if err != nil || first.Leaf.VerifyHostname(remoteTestName) != nil {
		t.Fatal("management certificate")
	}
	if _, err := h.get(&tls.ClientHelloInfo{ServerName: remoteTestName, SupportedVersions: []uint16{tls.VersionTLS12}}); err == nil {
		t.Fatal("legacy TLS accepted")
	}
	// Simulate entry into the normal renewal window.
	s.cert.mu.Lock()
	due := *s.cert.active.Load()
	leaf := *due.pair.Leaf
	leaf.NotAfter = time.Now().Add(time.Minute)
	due.pair.Leaf = &leaf
	s.cert.active.Store(&due)
	s.cert.plan.Next = time.Time{}
	s.cert.mu.Unlock()
	h.notify()
	awaitService(t, func() bool {
		return s.cert.active.Load().pair.Leaf.SerialNumber.Cmp(first.Leaf.SerialNumber) != 0 && s.cert.status()["busy"] == false
	})
	if f.aliasAdds != 1 || c.certs.active.Load() != primary {
		t.Fatal("renewal changed primary or CNAME")
	}
	restored, _ := newConsole(c.host, c.s, c.v, c.certs, false)
	defer restored.services.close()
	if _, err := restored.services.get(hello); err != nil || len(restored.remote.sessions) != 0 {
		t.Fatal("restoring management")
	}
	for _, file := range []string{"admin", serviceFile} {
		b, err := os.ReadFile(filepath.Join(c.v.dir, file))
		must(err)
		for _, v := range []string{remoteTestName, password, c.user.Remote.Handle, fakeConfig.Secret} {
			if strings.Contains(string(b), v) {
				t.Fatal("configuration in clear")
			}
		}
	}
	api("remote", M{"operation": "disable", "confirmed": true}, "")
	if _, err := h.get(hello); err == nil || f.aliases["console"] != fakeDomain || s.usable() {
		t.Fatal("disabled route")
	}
	if _, err := h.get(&tls.ClientHelloInfo{ServerName: fakeDomain}); err != nil {
		t.Fatal("sync disabled")
	}
	configureRemote(t, c, api, password)
	if f.aliasAdds != 1 || len(c.user.Remote.Keys) != 0 {
		t.Fatal("re-enabled with stale authorization")
	}
	c.setPassword(secret(24))
	if _, err := h.get(hello); err == nil || c.user.Remote != nil {
		t.Fatal("password reset left remote active")
	}
	disabled, _ := newConsole(c.host, c.s, c.v, c.certs, false)
	defer disabled.services.close()
	if _, err := disabled.services.get(hello); err == nil {
		t.Fatal("reactivation on restart")
	}
}

func publicRequest(method, path string, b M) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(encode(b)))
	r.Host = remoteTestHost
	r.RemoteAddr = "192.0.2.34:50001"
	r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, ServerName: remoteTestName}
	r.Header.Set("Origin", "https://"+remoteTestHost)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-LayoLink", "1")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("User-Agent", "Test (Linux) Firefox/1")
	return r
}

func publicCall(t *testing.T, c *console, r *http.Request, status int) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	c.services.handler(http.NotFoundHandler()).ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("%s %s got %d want %d", r.Method, r.URL.Path, w.Code, status)
	}
	return w
}
func TestRemoteOriginAndPermissions(t *testing.T) {
	c, _, api, password := remoteDemo(t)
	issueRemote(t, c, api, password)
	session := publicCall(t, c, publicRequest("GET", "/api/session", nil), 200)
	if parse(session.Body.String())["remote"] != true || str(parse(session.Body.String())["csrf"]) != "" || session.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("anonymous session")
	}
	for _, modify := range []func(*http.Request){
		func(r *http.Request) { r.Host = remoteTestName },
		func(r *http.Request) { r.Host = c.host },
		func(r *http.Request) { r.TLS.ServerName = fakeDomain },
		func(r *http.Request) { r.TLS.Version = tls.VersionTLS12 },
		func(r *http.Request) { r.TLS = nil },
		func(r *http.Request) { r.URL.Host = remoteTestHost },
	} {
		r := publicRequest("GET", "/api/session", nil)
		modify(r)
		publicCall(t, c, r, 421)
	}
	for _, modify := range []func(*http.Request){
		func(r *http.Request) { r.Header.Del("Origin") },
		func(r *http.Request) { r.Header.Set("Origin", "https://"+fakeDomain+":20443") },
		func(r *http.Request) { r.Header.Add("Origin", "https://"+remoteTestHost) },
		func(r *http.Request) { r.Header.Set("Origin", "https://"+remoteTestName) },
		func(r *http.Request) { r.Header.Set("X-Forwarded-Host", remoteTestHost) },
		func(r *http.Request) { r.Header.Set("X-Forwarded-For", "192.0.2.1") },
		func(r *http.Request) { r.Header.Set("Forwarded", "for=example.test") },
		func(r *http.Request) { r.Header.Set("X-Real-IP", "192.0.2.1") },
		func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") },
		func(r *http.Request) { r.Header.Del("X-LayoLink") },
		func(r *http.Request) { r.URL.RawQuery = "other" },
		func(r *http.Request) { r.RemoteAddr = "not-a-peer" },
	} {
		r := publicRequest("POST", "/api/login-options", M{"password": password})
		modify(r)
		publicCall(t, c, r, 403)
	}
	for _, cmd := range []string{"login", "claim", "reset", "password", "register", "role", "remote", "configure", "ports", "services", "backup", "restore", "github", "app-upload", "webdav", "schedule"} {
		publicCall(t, c, publicRequest("POST", "/api/"+cmd, M{}), 403)
	}
	publicCall(t, c, publicRequest("POST", "/api/login-options", M{"password": password}), 401)
	publicCall(t, c, publicRequest("POST", "/api/login-finish", M{}), 401)
	publicCall(t, c, publicRequest("POST", "/api/status", M{}), 401)
	publicCall(t, c, publicRequest("GET", "/health", nil), 403)
	for i := 0; i < 5; i++ {
		publicCall(t, c, publicRequest("POST", "/api/registration-options", M{}), 401)
	}
	publicCall(t, c, publicRequest("POST", "/api/login-options", M{"password": password}), 429)
	// The remote rate limit must not block the owner.
	api("remote", M{"operation": "pair", "name": "device", "password": password}, "")
	api("remote", M{"operation": "disable", "confirmed": true}, "")
	publicCall(t, c, publicRequest("GET", "/api/session", nil), 421)
}

func TestRemotePairExpiryAndIsolation(t *testing.T) {
	c, _, api, password := remoteDemo(t)
	issueRemote(t, c, api, password)
	pair := func() M { return api("remote", M{"operation": "pair", "name": "phone", "password": password}, "") }
	start := func(code any, status int) *httptest.ResponseRecorder {
		return publicCall(t, c, publicRequest("POST", "/api/registration-options", M{"code": code}), status)
	}
	p := pair()
	c.remote.pair.until = time.Now().Add(-time.Second)
	start(p["code"], 401)
	p = pair()
	rr := start(p["code"], 200)
	start(p["code"], 401)
	options := rr.Body.String()
	if !strings.Contains(options, `"userVerification":"required"`) || !strings.Contains(options, remoteTestName) || strings.Contains(options, str(p["code"])) {
		t.Fatal("registration options")
	}
	cookie := rr.Result().Cookies()[0]
	if cookie.Name != challengeCookie || cookie.Domain != "" || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("challenge scope")
	}
	finish := func() {
		r := publicRequest("POST", "/api/registration-finish", M{})
		r.AddCookie(cookie)
		publicCall(t, c, r, 401)
	}
	finish()
	finish()
	if len(c.remote.challenges) != 0 || len(c.user.Remote.Keys) != 0 || len(c.remote.sessions) != 0 {
		t.Fatal("unverified binding")
	}
	p = pair()
	cookie = start(p["code"], 200).Result().Cookies()[0]
	k := hash(cookie.Value)
	ch := c.remote.challenges[k]
	ch.until = time.Now().Add(-time.Second)
	c.remote.challenges[k] = ch
	finish()
	api("logout", M{}, "")
	if c.remote.pair != nil || len(c.remote.challenges) > 0 {
		t.Fatal("logout left pairing")
	}
	u := c.user
	for i := 0; i < remoteAuditLimit*2; i++ {
		u.logRemote("test", "", "", "")
	}
	if len(u.RemoteAudit) != remoteAuditLimit {
		t.Fatal("audit limit")
	}
}

func TestRemoteBindingRequiresOriginalOwner(t *testing.T) {
	c, _, api, password := remoteDemo(t)
	issueRemote(t, c, api, password)
	api("remote", M{"operation": "pair", "name": "tablet", "password": password}, "")
	p := c.remote.pair
	p.pending = &remoteKey{ID: secret(16), Name: p.name}
	p.confirmation = hash("FEEDBEAD")
	body := M{"operation": "approve", "id": p.id, "code": "FEEDBEAD", "confirmed": true}
	serviceLogin(t, c)("remote", body, "remote_stale")
	body["code"] = "00000000"
	api("remote", body, "remote_compare")
	body["code"] = "FEEDBEAD"
	api("remote", body, "remote_stale")
	if c.remote.pair != nil || len(c.user.Remote.Keys) != 0 || c.user.RemoteAudit[0].Action != "pairFailed" {
		t.Fatal("incorrect confirmation did not invalidate the pending key")
	}
}

func TestRemoteSessionBindingAndRevocation(t *testing.T) {
	c, _, api, password := remoteDemo(t)
	issueRemote(t, c, api, password)
	// Use in-memory records to test expiry without advancing the system
	// clock. The browser suite obtains real credentials and session cookies.
	key := remoteKey{ID: secret(16), Name: "tablet"}
	c.user.Remote.Keys = []remoteKey{key}
	m := c.remote
	issue := func() (*http.Request, string) {
		r := publicRequest("POST", "/api/status", M{})
		token, csrf := secret(32), secret(32)
		now := time.Now()
		m.sessions[hash(token)] = remoteSession{id: secret(16), keyID: key.ID, name: key.Name, csrf: csrf, ip: source(r), agent: hash(r.UserAgent()), started: now, idle: now.Add(remoteIdle), expires: now.Add(remoteLife)}
		r.AddCookie(&http.Cookie{Name: remoteCookie, Value: token})
		r.Header.Set("X-CSRF", csrf)
		return r, hash(token)
	}
	for _, change := range []string{"idle", "expires", "ip", "agent", "key", "csrf", "failed-login"} {
		r, k := issue()
		l := m.sessions[k]
		status := 401
		switch change {
		case "idle":
			l.idle = time.Now()
		case "expires":
			l.expires = time.Now()
		case "ip":
			r.RemoteAddr = "192.0.2.73:55000"
		case "agent":
			r.Header.Set("User-Agent", "different")
		case "key":
			l.keyID = secret(16)
		case "csrf":
			r.Header.Add("X-CSRF", secret(32))
			status = 403
		case "failed-login":
			r.URL.Path = "/api/login-finish"
		}
		m.sessions[k] = l
		publicCall(t, c, r, status)
		if len(m.sessions) != 0 {
			t.Fatalf("%s retained session", change)
		}
	}
	r, k := issue()
	l := m.sessions[k]
	publicCall(t, c, r, 200)
	if !l.idle.Equal(m.sessions[k].idle) {
		t.Fatal("background status refreshed idle timeout")
	}
	// Even a fully authenticated public session cannot request, use or
	// cancel a local administrator's pre-probe challenge.
	sensitive := draftRule("photos")
	sensitive["port"], sensitive["scheme"] = 9443, "https"
	review := obj(api("services", sensitive, "route_port")["risk"])
	if review["ticket"] == nil {
		t.Fatal("missing local risk challenge")
	}
	for _, op := range []string{"inspect", "cancelRisk", "apply"} {
		attempt := maps.Clone(sensitive)
		attempt["operation"], attempt["riskTicket"], attempt["riskConfirmed"] = op, review["ticket"], true
		req := publicRequest("POST", "/api/services", attempt)
		req.Header.Set("Cookie", r.Header.Get("Cookie"))
		req.Header.Set("X-CSRF", l.csrf)
		publicCall(t, c, req, 403)
	}
	if c.services.risk == nil || c.services.pending != nil {
		t.Fatal("public request changed local risk state")
	}
	w := httptest.NewRecorder()
	c.issueSession(w)
	other := publicRequest("POST", "/api/status", M{})
	other.AddCookie(w.Result().Cookies()[0])
	other.Header.Set("X-CSRF", l.csrf)
	publicCall(t, c, other, 401)
	if _, s := c.session(r); s.csrf != "" {
		t.Fatal("remote cookie accepted on private listener")
	}
	issue()
	m.challenges[secret(32)] = remoteChallenge{until: time.Now().Add(time.Minute)}
	api("remote", M{"operation": "logoutAll", "confirmed": true}, "")
	if len(m.sessions) != 0 || len(m.challenges) != 0 || c.user.Remote == nil || len(c.user.Remote.Keys) != 1 {
		t.Fatal("forced logout scope")
	}
	api("status", M{}, "")
}

func TestRemoteRestartChangedPortSuspends(t *testing.T) {
	c, _, api, password := remoteDemo(t)
	issueRemote(t, c, api, password)
	t.Setenv("HTTPS_PORT", "20453")
	changed, _ := newConsole(c.host, c.s, c.v, c.certs, false)
	defer changed.services.close()
	local := serviceLogin(t, changed)
	info := local("status", M{}, "")["remote"].(M)
	if info["suspended"] != true || info["enabled"] != false || info["ready"] != false {
		t.Fatal("changed public port unexpectedly active")
	}
	local("remote", M{"operation": "pair", "name": "tablet", "password": password}, "remote_not_ready")
	local("remote", M{"operation": "disable", "confirmed": true}, "")
	if changed.user.Remote != nil {
		t.Fatal("LAN could not recover")
	}
}
