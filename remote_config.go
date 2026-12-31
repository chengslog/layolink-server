package main

import (
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	managementKind      = "management"
	remoteDevices       = 8
	remoteAuditLimit    = 100
	remotePairLife      = 5 * time.Minute
	remoteChallengeLife = 2 * time.Minute
	remoteIdle          = 10 * time.Minute
	remoteLife          = time.Hour
)

// The public route is never a forwardSpec supplied by a client. The outer
// forwarding journal reserves the name. The opt-in and public credentials live
// with the encrypted administrator account, outside database backups.
type remoteAccount struct {
	Domain, Base, Zone, Port, NAS string
	Handle                        string
	Keys                          []remoteKey
}
type remoteKey struct {
	ID, Name   string
	Created    time.Time
	Credential webauthn.Credential
}

type remoteEvent struct {
	At      time.Time `json:"at"`
	Action  string    `json:"action"`
	IP      string    `json:"ip,omitempty"`
	Device  string    `json:"device,omitempty"`
	Browser string    `json:"browser,omitempty"`
}

func (u *administrator) logRemote(action, ip, device, browser string) {
	e := remoteEvent{time.Now().UTC(), action, ip, device, browser}
	u.RemoteAudit = append([]remoteEvent{e}, u.RemoteAudit[:min(len(u.RemoteAudit), remoteAuditLimit-1)]...)
}

func (c *console) saveRemote(u administrator, r *http.Request, action, device string) {
	u.logRemote(action, source(r), device, remoteBrowser(r))
	must(c.v.save("admin", u))
	c.user = u
}

type managementPreview struct {
	owner, ticket, domain, plan string
	expires                     time.Time
	config                      dnsSettings
	state                       *forwardState
}

type remotePair struct {
	id, owner, codeHash, name string
	until                     time.Time
	pending                   *remoteKey
	confirmation, ip, browser string
}

type remoteChallenge struct {
	session           *webauthn.SessionData
	ip, agent, pairID string
	until             time.Time
}

type remoteSession struct {
	id, keyID, name, csrf, ip, browser, agent string
	started, idle, expires                    time.Time
}

// Protected by console.mu. No preview, pairing secret, verification challenge
// or session survives a restart or crosses from one origin into the other.
type remoteState struct {
	preview    *managementPreview
	pair       *remotePair
	sessions   map[string]remoteSession
	challenges map[string]remoteChallenge
	attempts   map[string][]time.Time
	workers    chan struct{}
	requests   chan struct{}
	generation uint64
}

func newRemoteState() *remoteState {
	return &remoteState{sessions: map[string]remoteSession{}, challenges: map[string]remoteChallenge{}, attempts: map[string][]time.Time{}, workers: make(chan struct{}, 2), requests: make(chan struct{}, 12)}
}

func (m *remoteState) cancelPair() {
	m.pair = nil
	for k, ch := range m.challenges {
		if ch.pairID != "" {
			delete(m.challenges, k)
		}
	}
}
func (m *remoteState) endLocalSession(key string) {
	if m.pair != nil && m.pair.owner == key {
		m.cancelPair()
	}
	if m.preview != nil && m.preview.owner == key {
		m.preview = nil
	}
}
func (c *console) expireRemote(now time.Time) {
	m := c.remote
	if p := m.pair; p != nil {
		l, ok := c.sessions[p.owner]
		if !ok || !now.Before(p.until) || !now.Before(l.idle) || !now.Before(l.expires) {
			m.cancelPair()
		}
	}
	if p := m.preview; p != nil && !now.Before(p.expires) {
		m.preview = nil
	}
	for k, ch := range m.challenges {
		if !now.Before(ch.until) {
			delete(m.challenges, k)
		}
	}
	for k, s := range m.sessions {
		if !now.Before(s.idle) || !now.Before(s.expires) {
			delete(m.sessions, k)
		}
	}
}

func (h *serviceHub) managementInstance(domain string, enabled bool, old *serviceInstance, create bool) *serviceInstance {
	return h.instance(forwardSpec{Kind: managementKind, Domain: domain, Enabled: enabled}, old, create)
}

// Never infer activation from an old certificate, an orphaned directory, or
// a retained alias. A mismatch in the installation identity fails closed.
func (c *console) connectManagement() {
	c.remote = newRemoteState()
	h := c.services
	h.owner = c
	b := h.active.Load().book
	if b.Management == "" || h.broken {
		return
	}
	defer func() {
		if recover() != nil {
			c.log.note("远程管理", "管理证书目录不可用，远程入口保持关闭。请在局域网核对私有卷。")
		}
	}()
	cfg := h.primary.snapshot()
	a := c.user.Remote
	on := a != nil && a.Domain == b.Management && a.Base == cfg.Domain && a.Zone == cfg.Zone && a.Port == h.publicPort &&
		a.NAS == h.ports.nas && len(a.Handle) == 64 && len(a.Keys) <= remoteDevices && cfg.valid() &&
		a.Domain != cfg.Domain && strings.HasSuffix(a.Domain, "."+cfg.Zone) && b.Base == cfg.Domain && b.PublicPort == a.Port && b.NAS == a.NAS
	h.management.Store(h.managementInstance(b.Management, on, nil, false))
}

func (h *serviceHub) reserveManagement(name string) {
	snap := h.active.Load()
	b := snap.book
	b.Management = name
	if name != "" && !slices.Contains(b.ManagementNames, name) {
		b.ManagementNames = append(slices.Clone(b.ManagementNames), name)
	}
	b.Revision = secret(16)
	b.NAS = h.ports.nas
	b.PublicPort = h.publicPort
	b.Base = h.primary.snapshot().Domain
	must(h.v.save(serviceFile, b))
	h.active.Store(&forwardState{book: b, routes: snap.routes})
	h.clearReviews()
}

func (c *console) shutdownRemote() {
	if c.remote == nil {
		return
	}
	m := c.remote
	m.generation++
	m.preview = nil
	m.cancelPair()
	clear(m.challenges)
	clear(m.sessions)
	h := c.services
	if s := h.management.Load(); s != nil && s.spec.Enabled {
		// Revoke the live handler first, including multiplexed connections.
		s.close()
		h.management.Store(h.managementInstance(s.spec.Domain, false, s, false))
		h.notify()
	}
}

func (c *console) disableRemote(r *http.Request, action string) {
	c.shutdownRemote()
	u := c.user
	u.Remote = nil
	c.saveRemote(u, r, action, "")
}

func (c *console) managementStatus(owner string) M {
	c.expireRemote(time.Now())
	h := c.services
	name := h.active.Load().book.Management
	if name == "" && c.user.Remote != nil {
		// A damaged or missing routing journal must still leave the local
		// owner a way to identify and revoke the suspended account.
		name = c.user.Remote.Domain
	}
	m := M{"domain": name, "enabled": false, "ready": false, "events": c.user.RemoteAudit, "sessions": c.remote.sessionList(""), "devices": []M{}}
	if name != "" {
		m["public"] = net.JoinHostPort(name, h.publicPort)
	}
	if s := h.management.Load(); s != nil {
		m["enabled"] = s.usable()
		m["ready"] = s.usable() && s.cert.active.Load().valid()
		m["certificate"] = s.cert.status()
		m["cleanup"] = s.cert.pendingTXT()
	}
	if a := c.user.Remote; a != nil {
		m["suspended"] = m["enabled"] != true
		devices := []M{}
		for _, k := range a.Keys {
			devices = append(devices, M{"id": k.ID, "name": k.Name, "created": k.Created})
		}
		m["devices"] = devices
	}
	if p := c.remote.pair; p != nil {
		m["pair"] = M{"id": p.id, "name": p.name, "expires": p.until, "submitted": p.pending != nil, "owner": p.owner == owner, "ip": p.ip, "browser": p.browser}
	}
	return m
}
func (m *remoteState) sessionList(current string) []M {
	list := []M{}
	for _, s := range m.sessions {
		list = append(list, M{"id": s.id, "current": s.id == current, "device": s.name, "ip": s.ip, "browser": s.browser, "started": s.started, "expires": minTime(s.expires, s.idle)})
	}
	sort.Slice(list, func(i, j int) bool { return list[i]["started"].(time.Time).After(list[j]["started"].(time.Time)) })
	return list
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// Called only by console.ServeHTTP, following the LAN address, password
// session, Origin and CSRF checks. Never registered on the public mux.
func (c *console) managementAction(r *http.Request, b M, owner string) M {
	c.expireRemote(time.Now())
	h, m := c.services, c.remote
	op := str(b["operation"])
	s := h.management.Load()
	switch op {
	case "preview", "enable":
		return c.configureManagement(r, b, owner)
	case "disable":
		check(b["confirmed"] == true, 422, "confirm")
		c.disableRemote(r, "disable")
	case "forget":
		check(b["confirmed"] == true, 422, "confirm")
		c.verify(r, str(b["password"]))
		check(h.op.TryLock(), 409, "route_busy")
		defer h.op.Unlock()
		check(c.user.Remote == nil && h.active.Load().book.Management != "", 409, "remote_stale")
		if s != nil {
			s.cert.mu.Lock()
			defer s.cert.mu.Unlock()
			check(!s.cert.busy, 409, "issuing")
			check(!s.cert.pendingTXT(), 409, "route_cleanup")
		}
		h.reserveManagement("")
		if s != nil {
			s.close()
		}
		h.management.Store(nil)
		c.saveRemote(c.user, r, "forget", "")
	case "retry":
		check(s != nil && (s.usable() || s.cert.pendingTXT()), 409, "remote_stale")
		s.cert.retry()
		h.notify()
	case "pair":
		c.verify(r, str(b["password"]))
		check(c.user.Remote != nil && s != nil && s.usable() && s.cert.active.Load().valid(), 409, "remote_not_ready")
		check(len(c.user.Remote.Keys) < remoteDevices, 409, "remote_limit")
		name := strings.TrimSpace(str(b["name"]))
		check(name != "" && jslen(name) <= 32 && strings.IndexFunc(name, unicode.IsControl) < 0, 422, "remote_device")
		code := strings.ToUpper(secret(12))
		m.cancelPair()
		p := &remotePair{id: secret(16), owner: owner, codeHash: hash(code), name: name, until: time.Now().Add(remotePairLife)}
		c.saveRemote(c.user, r, "pair", name)
		m.pair = p
		return M{"code": code, "expires": p.until, "public": net.JoinHostPort(s.spec.Domain, h.publicPort)}
	case "cancel":
		check(m.pair != nil && same(m.pair.id, str(b["id"])), 409, "remote_stale")
		m.cancelPair()
		c.saveRemote(c.user, r, "cancel", "")
	case "approve":
		p := m.pair
		check(p != nil && p.pending != nil && same(owner, p.owner) && same(p.id, str(b["id"])) && c.user.Remote != nil &&
			s != nil && s.usable() && s.cert.active.Load().valid(), 409, "remote_stale")
		check(b["confirmed"] == true, 422, "confirm")
		m.cancelPair()
		if !same(p.confirmation, hash(strings.ToUpper(strings.TrimSpace(str(b["code"]))))) {
			c.saveRemote(c.user, r, "pairFailed", p.name)
			check(false, 403, "remote_compare")
		}
		u := c.user
		a := *u.Remote
		check(len(a.Keys) < remoteDevices, 409, "remote_limit")
		a.Keys = append(slices.Clone(a.Keys), *p.pending)
		u.Remote = &a
		c.saveRemote(u, r, "approve", p.name)
	case "revokeKey":
		check(b["confirmed"] == true && c.user.Remote != nil, 422, "confirm")
		u := c.user
		a := *u.Remote
		i := slices.IndexFunc(a.Keys, func(k remoteKey) bool { return same(k.ID, str(b["id"])) })
		check(i >= 0, 409, "remote_stale")
		k := a.Keys[i]
		a.Keys = slices.Delete(slices.Clone(a.Keys), i, i+1)
		u.Remote = &a
		m.endKey(k.ID)
		c.saveRemote(u, r, "revokeKey", k.Name)
	case "logoutSession", "logoutAll":
		check(b["confirmed"] == true, 422, "confirm")
		c.revokeRemoteSession(r, op, str(b["id"]))
	default:
		check(false, 422, "invalid")
	}
	return M{"ok": true}
}

func (m *remoteState) endKey(id string) {
	m.generation++
	for k, v := range m.sessions {
		if v.keyID == id {
			delete(m.sessions, k)
		}
	}
	// An outstanding assertion may name the revoked key.
	clear(m.challenges)
	m.cancelPair()
}
func (c *console) revokeRemoteSession(r *http.Request, op, id string) {
	m := c.remote
	if op == "logoutAll" {
		m.generation++
		clear(m.sessions)
		clear(m.challenges)
		m.cancelPair()
		c.saveRemote(c.user, r, op, "")
		return
	}
	for key, s := range m.sessions {
		if same(id, s.id) {
			delete(m.sessions, key)
			c.saveRemote(c.user, r, op, s.name)
			return
		}
	}
	check(false, 409, "remote_stale")
}

func (c *console) configureManagement(r *http.Request, b M, owner string) M {
	h, m := c.services, c.remote
	check(h.op.TryLock(), 409, "route_busy")
	defer h.op.Unlock()
	check(!h.broken && (h.v.routes == nil || h.v.routes.healthy()), 409, "route_storage")
	snap := h.active.Load()
	cfg := h.primary.snapshot()
	primary := h.primary.active.Load()
	check(cfg.valid() && primary.valid() && primary.domain == cfg.Domain && h.ports.nas != "" && h.ports.syncPort > 1024 && h.ports.syncPort <= 65535, 409, "route_setup")
	check(c.user.Remote == nil, 409, "remote_stale")
	isPreview := str(b["operation"]) == "preview"
	var p *managementPreview
	if isPreview {
		m.preview = nil
		c.verify(r, str(b["password"]))
		label := strings.ToLower(strings.TrimSpace(str(b["subdomain"])))
		name := label + "." + cfg.Zone
		check(dnsLabel.MatchString(label) && validHost(name) && name != cfg.Domain, 422, "route_domain")
		check(snap.routes[name] == nil && (snap.book.Management == "" || snap.book.Management == name), 409, "remote_reserved")
		// A removed ordinary site may have installed a service worker. Never
		// assign that same browser origin to an administrator.
		if !slices.Contains(snap.book.ManagementNames, name) {
			_, err := os.Lstat(filepath.Join(h.v.dir, serviceDirectory(name)))
			check(errors.Is(err, os.ErrNotExist), 409, "remote_reserved")
		}
		p = &managementPreview{owner: owner, domain: name, config: cfg, state: snap, ticket: secret(24), expires: time.Now().Add(remotePairLife)}
		m.preview = p
	} else {
		p = m.preview
		check(p != nil && same(p.ticket, str(b["ticket"])) && same(p.owner, owner) && p.state == snap && p.config == cfg && time.Now().Before(p.expires), 409, "remote_stale")
		check(b["confirmed"] == true, 422, "confirm")
	}
	spec := forwardSpec{Domain: p.domain}
	// AliDNS calls may block. Preserve immediate LAN revocation and re-check
	// the original session, account, configuration and reservation each time.
	probe := func(add bool) (plan string) {
		c.mu.Unlock()
		defer c.mu.Lock()
		if add {
			h.addCNAME(spec, cfg)
		}
		return h.dnsPlan(r.Context(), spec, cfg)
	}
	validate := func() {
		check(c.authorize(r, false) == owner && m.preview == p && h.active.Load() == snap && h.primary.snapshot() == cfg &&
			c.user.Remote == nil && time.Now().Before(p.expires), 409, "remote_stale")
	}
	plan := probe(false)
	validate()
	if isPreview {
		p.plan = plan
		return M{"ticket": p.ticket, "public": net.JoinHostPort(p.domain, h.publicPort), "base": cfg.Domain, "dns": plan, "expires": p.expires}
	}
	check(plan == p.plan, 409, "remote_stale")
	if plan == "add" {
		plan = probe(true)
		validate()
		check(plan == "existing", 409, "route_conflict")
	}
	m.preview = nil
	old := h.management.Load()
	if old != nil {
		check(!old.usable() && old.spec.Domain == p.domain, 409, "remote_stale")
		old.cert.mu.Lock()
		defer old.cert.mu.Unlock()
		check(!old.cert.busy, 409, "issuing")
	}
	s := h.managementInstance(p.domain, true, old, true)
	if old == nil || snap.book.Base != cfg.Domain || snap.book.NAS != h.ports.nas || snap.book.PublicPort != h.publicPort {
		h.reserveManagement(p.domain)
	}
	u := c.user
	u.Remote = &remoteAccount{Domain: p.domain, Base: cfg.Domain, Zone: cfg.Zone, Port: h.publicPort, NAS: h.ports.nas, Handle: secret(32)}
	c.saveRemote(u, r, "enable", "")
	if old != nil {
		old.close()
		s.cert.plan = renewal{}
	}
	h.management.Store(s)
	h.notify()
	return M{"ok": true}
}
