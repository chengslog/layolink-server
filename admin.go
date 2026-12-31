package main

import (
	"crypto/subtle"
	"embed"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

//go:embed web/index.html web/tokens.css web/theme.css web/controls.css web/app.css web/controls.js web/app.js web/ports.js web/webdav.js web/services.js web/backups.js web/remote.js web/theme.js web/app-icon.png web/logo-horizontal.svg web/logo-vertical.svg
var resources embed.FS

const cookieName = "__Host-layolink"

type administrator struct {
	Salt        string
	Password    []byte
	Recovery    string
	Remote      *remoteAccount `json:",omitempty"`
	RemoteAudit []remoteEvent  `json:",omitempty"`
}
type login struct {
	csrf          string
	expires, idle time.Time
}
type console struct {
	bound      bool
	host       string
	s          store
	v          vault
	certs      *certificates
	log        *activity
	mu         sync.Mutex
	user       administrator
	sessions   map[string]login
	claimHash  string
	claimUntil time.Time
	failures   map[string][]time.Time
	started    time.Time
	migrated   bool
	ports      *portControl
	dav        *davRelay
	services   *serviceHub
	backups    *backupScheduler
	apps       *appCatalog
	remote     *remoteState
}

func openConsole(host string, s store, v vault, c *certificates, lan *managementTLS, migrated bool) (*console, string) {
	con := &console{host: host, s: s, v: v, certs: c, log: c.log, sessions: map[string]login{}, failures: map[string][]time.Time{}, started: time.Now(), migrated: migrated}
	code := ""
	con.ports = newPortControl(host, v)
	con.dav = newDAV(v, con.ports, c)
	con.services = newServiceHub(v, con.ports, c, con.dav, lan)
	if con.services.localIdentity(con.dav.binding.Fingerprint) {
		con.dav.replace(nil)
		con.dav.issue = "invalid"
	}
	con.apps = loadApps("/apps", v)
	con.backups = newBackupScheduler(s, v, c.log, "/backups")
	if v.exists("admin") {
		must(v.load("admin", &con.user))
		require(len(con.user.Password) == 32 && len(con.user.Salt) == 32)
	} else {
		code = strings.ToUpper(secret(12))
		con.claimHash = hash(code)
		con.claimUntil = time.Now().Add(15 * time.Minute)
	}
	con.connectManagement()
	return con, code
}
func same(a, b string) bool         { return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
func source(r *http.Request) string { ip, _, _ := net.SplitHostPort(r.RemoteAddr); return ip }
func lanIPv4(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil && (ip.IsPrivate() || ip.IsLoopback())
}
func consoleHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'; connect-src 'self'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
}

// Only embedded public assets are shared. In particular /health, /api/session
// and every POST are owned by their respective, separate security domains.
func consoleAsset(w http.ResponseWriter, path string) bool {
	switch path {
	case "/", "/tokens.css", "/theme.css", "/controls.css", "/app.css", "/controls.js", "/app.js", "/ports.js", "/webdav.js", "/services.js", "/backups.js", "/remote.js", "/theme.js", "/logo-horizontal.svg", "/logo-vertical.svg":
		if path == "/" {
			path = "/index.html"
		}
		b, err := resources.ReadFile("web" + path)
		must(err)
		w.Header().Set("Content-Type", mime.TypeByExtension(filepath.Ext(path)))
		_, _ = w.Write(b)
		return true
	}
	return false
}
func (c *console) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer handle(w, c.log)
	consoleHeaders(w)
	check(r.TLS != nil && lanIPv4(source(r)) && r.Host == c.host && r.Header.Get("Forwarded") == "" && r.Header.Get("X-Forwarded-For") == "" && r.Header.Get("X-Forwarded-Host") == "", 403, "lan_only")
	if r.Method == "GET" {
		if consoleAsset(w, r.URL.Path) {
			return
		}
		switch r.URL.Path {
		case "/health":
			c.s.serveHealth(w)
		case "/api/session":
			c.mu.Lock()
			defer c.mu.Unlock()
			_, l := c.session(r)
			send(w, 200, M{"claimed": len(c.user.Password) > 0, "csrf": l.csrf, "claimUntil": c.claimUntil, "version": revision, "release": releaseVersion})
		default:
			send(w, 404, M{"error": "not_found"})
		}
		return
	}
	check(r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/api/") && r.Header.Get("Origin") == "https://"+c.host && r.Header.Get("X-LayoLink") == "1" && r.URL.RawQuery == "", 403, "origin")
	cmd := strings.TrimPrefix(r.URL.Path, "/api/")
	if cmd == "app-upload" {
		func() { c.mu.Lock(); defer c.mu.Unlock(); c.authorize(r, true) }()
		c.publishApp(w, r, true)
		return
	}
	if cmd == "restore" {
		c.restoreUpload(w, r)
		return
	}
	check(r.Header.Get("Content-Type") == "application/json", 415, "json_required")
	b := decode(body(r, 16<<10))
	if cmd == "webdav" {
		send(w, 200, c.davAction(r, b))
		return
	}
	if cmd == "services" {
		send(w, 200, c.serviceAction(r, b))
		return
	}
	if cmd == "ports" {
		send(w, 200, c.portAction(r, b))
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if in(cmd, "login", "claim", "reset") {
		c.login(w, r, cmd, b)
		return
	}
	key := c.authorize(r, cmd != "status" || b["touch"] == true)
	var result M
	switch cmd {
	case "logout":
		delete(c.sessions, key)
		c.remote.endLocalSession(key)
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
		result = M{"ok": true}
	case "status":
		result = c.status()
		result["remote"] = c.managementStatus(key)
	case "remote":
		result = c.managementAction(r, b, key)
	case "github":
		result = c.feedAction(b)
	case "apps":
		result = c.appAction(str(b["operation"]))
	case "schedule":
		result = c.changeSchedule(b)
	case "password":
		c.verify(r, str(b["password"]))
		recovery := c.setPassword(str(b["next"]))
		csrf := c.issueSession(w)
		result = M{"csrf": csrf, "recovery": recovery}
	case "configure":
		h := c.services
		check(h.op.TryLock(), 409, "route_busy")
		defer h.op.Unlock()
		book := h.active.Load().book
		check(!slices.Contains(book.ManagementNames, strings.ToLower(strings.TrimSpace(str(b["domain"])))), 409, "remote_reserved")
		if len(book.Rules) != 0 || book.Management != "" || h.broken {
			cfg := c.certs.snapshot()
			check(strings.EqualFold(strings.TrimSpace(str(b["domain"])), cfg.Domain) && strings.EqualFold(strings.TrimSpace(str(b["zone"])), cfg.Zone), 409, "route_base")
		}
		c.certs.configure(b)
		h.clearReviews()
		h.notify()
		result = M{"ok": true}
	case "renew":
		c.certs.retry()
		result = M{"ok": true}
	case "register", "role", "revoke", "freeze", "abandon":
		id, arg := strings.TrimSpace(str(b["id"])), str(b["role"])
		if cmd == "freeze" || cmd == "abandon" {
			arg = str(b["request"])
			check(b["confirmed"] == true, 422, "confirm")
		}
		if cmd == "register" {
			check(valid(id) && jslen(id) <= 64 && !strings.ContainsAny(id, "\r\n\t"), 422, "device_name")
		}
		result = c.s.atomic(func(t tx) M { return t.admin(cmd, id, arg) })
		c.log.note("设备与写回", map[string]string{"register": "已创建设备，令牌仅本次可见。", "role": "设备权限已更新。", "revoke": "设备令牌已撤销。", "freeze": "写回已冻结，需核对落盘结果。", "abandon": "已解除经人工核实未执行的写回。"}[cmd])
	case "backup", "previous":
		path := filepath.Join(c.v.dir, "before-restore.age")
		if cmd == "backup" {
			check(c.backups.op.TryLock(), 409, "schedule_busy")
			defer c.backups.op.Unlock()
			pass := str(b["pass"])
			check(passOK(pass) && !c.matchesPassword(pass), 422, "backup_pass")
			tmp, clean := workspace(c.v.dir)
			defer clean()
			path = filepath.Join(tmp, "export.age")
			c.s.backupFile(c.v.dir, pass, path)
		}
		f, err := os.Open(path)
		must(err)
		defer f.Close()
		h := w.Header()
		h.Set("Content-Type", "application/octet-stream")
		h.Set("Content-Disposition", "attachment; filename=layolink-"+cmd+"-"+time.Now().UTC().Format("20060102-150405")+".db.age")
		if _, err := io.Copy(w, f); err == nil {
			c.log.note("加密备份", "已导出加密数据库快照。")
		}
		return
	default:
		send(w, 404, M{"error": "not_found"})
		return
	}
	send(w, 200, result)
}
func (c *console) session(r *http.Request) (string, login) {
	cookie, err := r.Cookie(cookieName)
	if err != nil {
		return "", login{}
	}
	key := hash(cookie.Value)
	s, ok := c.sessions[key]
	if !ok || time.Now().After(s.expires) || time.Now().After(s.idle) {
		delete(c.sessions, key)
		return "", login{}
	}
	return key, s
}
func (c *console) authorize(r *http.Request, touch bool) string {
	k, s := c.session(r)
	check(k != "", 401, "login_required")
	check(same(s.csrf, r.Header.Get("X-CSRF")), 403, "csrf")
	if touch {
		s.idle = time.Now().Add(30 * time.Minute)
		c.sessions[k] = s
	}
	return k
}
func (c *console) issueSession(w http.ResponseWriter) string {
	token := secret(32)
	csrf := secret(32)
	now := time.Now()
	for k, v := range c.sessions {
		if now.After(v.idle) || now.After(v.expires) {
			delete(c.sessions, k)
		}
	}
	if len(c.sessions) >= 8 {
		for k := range c.sessions {
			delete(c.sessions, k)
			break
		}
	}
	c.sessions[hash(token)] = login{csrf, now.Add(8 * time.Hour), now.Add(30 * time.Minute)}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: token, Path: "/", MaxAge: 28800, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	return csrf
}
func (c *console) attempt(r *http.Request, match func() bool) {
	ip := source(r)
	n := time.Now()
	for k, times := range c.failures {
		for len(times) > 0 && n.Sub(times[0]) > 5*time.Minute {
			times = times[1:]
		}
		if len(times) == 0 {
			delete(c.failures, k)
		} else {
			c.failures[k] = times
		}
	}
	check(len(c.failures[ip]) < 6 && len(c.failures["all"]) < 40, 429, "slow_down")
	if !match() {
		for _, k := range []string{ip, "all"} {
			c.failures[k] = append(c.failures[k], n)
		}
		c.log.note("管理登录", "验证失败，请核对密码或一次性代码。")
		check(false, 401, "credentials")
	}
	delete(c.failures, ip)
}
func (c *console) verify(r *http.Request, password string) {
	c.attempt(r, func() bool { return c.matchesPassword(password) })
}
func (c *console) matchesPassword(password string) bool {
	return len(c.user.Password) > 0 && len(password) <= 256 && subtle.ConstantTimeCompare(derive(password, []byte(c.user.Salt)), c.user.Password) == 1
}
func passOK(s string) bool {
	return len([]rune(s)) >= 12 && len(s) <= 256 && strings.TrimSpace(s) != ""
}
func (c *console) setPassword(password string) string {
	check(passOK(password), 422, "password")
	recovery := secret(24)
	u := administrator{Salt: secret(16), Recovery: hash(recovery)}
	u.Password = derive(password, []byte(u.Salt))
	u.RemoteAudit = c.user.RemoteAudit
	if c.user.Remote != nil {
		u.logRemote("password", "", "", "")
	}
	must(c.v.save("admin", u))
	c.shutdownRemote()
	if c.bound && c.v.exists("claim-pending") {
		must(os.Remove(filepath.Join(c.v.dir, "claim-pending")))
	}
	c.user = u
	c.sessions = map[string]login{}
	c.claimHash = ""
	c.claimUntil = time.Time{}
	return recovery
}
func (c *console) login(w http.ResponseWriter, r *http.Request, cmd string, b M) {
	password, code := str(b["password"]), strings.TrimSpace(str(b["code"]))
	m := M{}
	switch cmd {
	case "claim":
		check(len(c.user.Password) == 0 && !time.Now().After(c.claimUntil), 403, "claim_unavailable")
		c.attempt(r, func() bool { return same(c.claimHash, hash(strings.ToUpper(code))) })
		m["recovery"] = c.setPassword(password)
		c.log.note("首次认领", "管理员已建立，认领码已作废。")
	case "reset":
		c.attempt(r, func() bool { return same(c.user.Recovery, hash(code)) })
		m["recovery"] = c.setPassword(password)
		c.log.note("账户安全", "恢复码已使用，原会话和旧恢复码已失效。")
	case "login":
		c.verify(r, password)
	}
	m["csrf"] = c.issueSession(w)
	send(w, 200, m)
}
func (c *console) status() M {
	cert := c.certs.status()
	m := c.s.atomic(func(t tx) M {
		p := t.pending()
		if p != nil {
			p["frozen"] = t.ticket(p["request"])["phase"] == "frozen"
		}
		// Logical size includes committed pages in the WAL. No host mount or
		// Docker socket is necessary to show where this process stores its data.
		storage := M{
			"database":      filepath.ToSlash(c.s.path),
			"privateDir":    filepath.ToSlash(c.v.dir),
			"databaseBytes": t.one("SELECT page_size * page_count AS bytes FROM pragma_page_size, pragma_page_count")["bytes"],
		}
		return M{
			"devices":   t.all("SELECT id,role,n,token IS NULL AS revoked FROM devices ORDER BY rowid"),
			"rev":       t.head(),
			"confirmed": t.checkpoint(),
			"pending":   p,
			"held":      t.held(),
			"origins":   len(t.origins()),
			"storage":   storage,
		}
	})
	m["certificate"] = cert
	m["port"] = env("HTTPS_PORT", "18443")
	m["ports"] = c.ports.status()
	m["webdav"] = c.dav.status()
	m["services"] = c.services.status()
	m["started"] = c.started
	m["migrated"] = c.migrated
	m["previous"] = c.v.exists("before-restore.age")
	m["apps"] = c.apps.status()
	m["schedule"] = c.backups.status()
	c.log.mu.Lock()
	defer c.log.mu.Unlock()
	m["events"] = append([]M{}, c.log.events...)
	m["last"] = c.log.last
	m["presenceWindowSeconds"] = int(presenceWindow / time.Second)
	sample := time.Now()
	for _, d := range m["devices"].([]M) {
		seen := c.log.devices[str(d["id"])]
		d["presence"] = devicePresence(sample, seen, num(d["revoked"]) != 0)
		d["last"] = ""
		if !seen.IsZero() {
			d["last"] = seen.UTC().Format(time.RFC3339)
		}
	}
	return m
}

// Check the backup passphrase and confirmation before streaming the upload. Never
// use ParseMultipartForm, which can spool arbitrary inputs to shared /tmp.
func (c *console) restoreUpload(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.authorize(r, true)
	check(c.backups.op.TryLock(), 409, "schedule_busy")
	defer c.backups.op.Unlock()
	r.Body = http.MaxBytesReader(w, r.Body, backupMax+16<<20)
	reader, err := r.MultipartReader()
	check(err == nil, 400, "invalid")
	part := func(name string) io.Reader {
		p, e := reader.NextPart()
		check(e == nil && p.FormName() == name, 400, "invalid")
		return p
	}
	field := func(name string) string {
		b, e := io.ReadAll(io.LimitReader(part(name), 257))
		check(e == nil && len(b) <= 256, 422, "invalid")
		return string(b)
	}
	pass := field("pass")
	check(passOK(pass) && field("confirm") == "RESTORE", 422, "confirm")
	// A DB restore never imports forwarding permissions. Serialize it with
	// route changes so a pre-restore review cannot complete afterwards.
	check(c.services.op.TryLock(), 409, "route_busy")
	defer c.services.op.Unlock()
	c.s.restore(c.v.dir, pass, part("file"))
	c.services.clearReviews()
	if c.user.Remote != nil {
		c.disableRemote(r, "restore")
	}
	c.log.clearDevices()
	c.log.note("恢复完成", "已更换同步代际并撤销设备，未决写回已冻结。请重新配对并核对数据。")
	send(w, 200, M{"ok": true})
}
