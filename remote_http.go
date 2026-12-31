package main

import (
	"net/http"
	"net/netip"
	"strings"
	"time"
)

func exactHeader(r *http.Request, key, value string) bool {
	values := r.Header.Values(key)
	return len(values) == 1 && values[0] == value
}

// The public listener is a direct TLS endpoint, not a trusted proxy boundary.
// Never derive the security origin, peer identity or port from request headers.
func directRemoteRequest(r *http.Request) bool {
	ip, err := netip.ParseAddr(source(r))
	if err != nil || (!ip.IsGlobalUnicast() && !ip.IsLoopback()) || ip.Zone() != "" {
		return false
	}
	for name := range r.Header {
		name = strings.ToLower(name)
		if name == "forwarded" || name == "x-real-ip" || strings.HasPrefix(name, "x-forwarded-") {
			return false
		}
	}
	logo := r.Method == http.MethodGet && in(r.URL.Path, "/logo-horizontal.svg", "/logo-vertical.svg") && r.URL.RawQuery == "v=2"
	return !r.URL.ForceQuery && (r.URL.RawQuery == "" || logo) && r.URL.RawPath == ""
}

// Called after serviceHub has independently verified SNI, TLS, Host, route
// lifetime and certificate on this stream. Never dispatch to the LAN mux.
func (c *console) serveRemote(w http.ResponseWriter, r *http.Request, s *serviceInstance) {
	defer handle(w, c.log)
	consoleHeaders(w)
	w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), publickey-credentials-create=(self), publickey-credentials-get=(self)")
	check(directRemoteRequest(r), 403, "origin")
	select {
	case c.remote.requests <- struct{}{}:
		defer func() { <-c.remote.requests }()
	default:
		check(false, 429, "slow_down")
	}
	path := r.URL.Path
	if r.Method == http.MethodGet && consoleAsset(w, path) {
		return
	}
	origin := "https://" + r.Host
	check(len(r.Header.Values("Sec-Fetch-Site")) == 0 || exactHeader(r, "Sec-Fetch-Site", "same-origin"), 403, "origin")
	if r.Method == http.MethodGet && path == "/api/session" {
		check(len(r.Header.Values("Origin")) == 0 || exactHeader(r, "Origin", origin), 403, "origin")
		result := func() M {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.checkRemote(s)
			c.expireRemote(time.Now())
			_, l := c.remoteSession(r)
			return M{"remote": true, "csrf": l.csrf, "version": revision, "release": releaseVersion}
		}()
		send(w, 200, result)
		return
	}
	check(r.Method == http.MethodPost && strings.HasPrefix(path, "/api/") && exactHeader(r, "Origin", origin) && exactHeader(r, "X-LayoLink", "1"), 403, "origin")
	check(exactHeader(r, "Content-Type", "application/json"), 415, "json_required")
	cmd := strings.TrimPrefix(path, "/api/")
	check(in(cmd, "registration-options", "registration-finish", "login-options", "login-finish", "status", "logout", "logoutSession", "logoutAll", "revoke", "disableService"), 403, "local_only")
	raw := body(r, 32<<10)
	result := func() M {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.checkRemote(s)
		c.expireRemote(time.Now())
		switch cmd {
		case "registration-options", "login-options":
			return c.beginRemote(w, r, s, cmd == "registration-options", decode(raw))
		case "registration-finish", "login-finish":
			return c.finishRemote(w, r, cmd == "registration-finish", raw)
		}
		key, l := c.remoteSession(r)
		check(key != "", 401, "login_required")
		if !exactHeader(r, "X-CSRF", l.csrf) {
			delete(c.remote.sessions, key)
			check(false, 403, "csrf")
		}
		b := decode(raw)
		if cmd != "status" || b["touch"] == true {
			l.idle = time.Now().Add(remoteIdle)
			c.remote.sessions[key] = l
		}
		return c.remoteAction(w, r, cmd, b, key, l)
	}()
	send(w, 200, result)
}

// Only containment operations are available remotely. In particular no
// credential issuance, write permission grants, restore, new public exposure,
// arbitrary destinations, files, DNS settings or router controls.
func (c *console) remoteAction(w http.ResponseWriter, r *http.Request, cmd string, b M, key string, l remoteSession) M {
	if cmd == "status" {
		return c.remoteStatus(l)
	}
	check(cmd == "logout" || b["confirmed"] == true, 422, "confirm")
	id := str(b["id"])
	switch cmd {
	case "logout":
		delete(c.remote.sessions, key)
		c.saveRemote(c.user, r, cmd, l.name)
	case "logoutSession", "logoutAll":
		c.revokeRemoteSession(r, cmd, id)
	case "revoke":
		c.s.atomic(func(t tx) M { return t.admin("revoke", id, "") })
		c.saveRemote(c.user, r, cmd, id)
		c.log.note("设备与写回", "已从远程管理撤销设备令牌。")
	case "disableService":
		h := c.services
		check(h.op.TryLock(), 409, "route_busy")
		defer h.op.Unlock()
		snap := h.active.Load()
		s := snap.routes[id]
		check(s != nil && s.spec.Enabled && same(snap.book.Revision, str(b["revision"])), 409, "route_stale")
		check(!h.broken && (h.v.routes == nil || h.v.routes.healthy()), 409, "route_storage")
		spec := s.spec
		spec.Enabled = false
		h.commit(spec, false, false)
		c.saveRemote(c.user, r, cmd, spec.Domain)
		c.log.note("服务转发", "已从远程管理停用一项服务。")
	default:
		check(false, 403, "local_only")
	}
	_, active := c.remote.sessions[key]
	if !active {
		setRemoteCookie(w, remoteCookie, "", -time.Second)
	}
	return M{"ok": true, "signedOut": !active}
}

// Build the remote response from a small allowlist. Future fields added to
// LAN status must not silently expose credentials, paths, content or settings.
func (c *console) remoteStatus(l remoteSession) M {
	m := c.s.atomic(func(t tx) M {
		return M{"devices": t.all("SELECT id,role,token IS NULL AS revoked FROM devices ORDER BY rowid"),
			"rev": t.head(), "confirmed": t.checkpoint(), "pending": t.pending() != nil}
	})
	now := time.Now()
	c.log.mu.Lock()
	for _, d := range m["devices"].([]M) {
		seen := c.log.devices[str(d["id"])]
		d["presence"] = devicePresence(now, seen, num(d["revoked"]) != 0)
		if !seen.IsZero() {
			d["last"] = seen.UTC()
		}
	}
	c.log.mu.Unlock()
	snap := c.services.active.Load()
	rules := []M{}
	for _, r := range snap.book.Rules {
		s := snap.routes[r.Domain]
		rules = append(rules, M{"domain": r.Domain, "name": r.Name, "enabled": r.Enabled, "ready": s.usable() && s.cert.active.Load().valid()})
	}
	m["services"] = M{"rules": rules, "revision": snap.book.Revision}
	m["events"] = c.user.RemoteAudit
	m["sessions"] = c.remote.sessionList(l.id)
	m["expires"] = minTime(l.idle, l.expires)
	m["started"] = c.started
	if a := c.certs.active.Load(); a.valid() {
		m["syncExpires"] = a.pair.Leaf.NotAfter
	}
	return m
}
