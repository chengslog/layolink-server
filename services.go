package main

import (
	"context"
	"crypto/tls"
	"errors"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
)

const serviceFile = "forwarding"
const maxForwards = 24

// Service metadata is encrypted in the existing private volume. TLS private
// keys, login secrets and SSH credentials are never part of this document.
type forwardSpec struct {
	Name        string    `json:"name"`
	Domain      string    `json:"domain"`
	Kind        string    `json:"kind"`
	Scheme      string    `json:"scheme"`
	IP          string    `json:"ip"`
	Port        int       `json:"port"`
	WebSocket   bool      `json:"websocket"`
	ManualDNS   bool      `json:"manualDNS"`
	Fingerprint string    `json:"fingerprint,omitempty"`
	Expires     time.Time `json:"expires,omitzero"`
	Enabled     bool      `json:"enabled"`
	Checked     time.Time `json:"checked,omitzero"`
}

func (r forwardSpec) target() string { return net.JoinHostPort(r.IP, strconv.Itoa(r.Port)) }

type forwardBook struct {
	Revision, Base, NAS, PublicPort string
	Rules                           []forwardSpec
	// A reservation is not authorization to serve the console. The separate
	// encrypted administrator record holds its opt-in and approved passkeys.
	Management      string   `json:",omitempty"`
	ManagementNames []string `json:",omitempty"`
	// Only the authenticated forwarding book carries these bindings. They
	// are neither request parameters nor included in status or DB backups.
	RiskApprovals map[string]string `json:",omitempty"`
}

type serviceInstance struct {
	spec forwardSpec
	cert *certificates
	dav  *davRelay
	web  *webRoute
	ctx  context.Context
	stop context.CancelFunc
}

type forwardState struct {
	book   forwardBook
	routes map[string]*serviceInstance
}

// Publish new immutable routing tables atomically. Network checks never lock
// the console, an existing transfer, or the sync service.
type serviceHub struct {
	v          vault
	primary    *certificates
	lan        *managementTLS
	ports      *portControl
	legacyPort int
	publicPort string
	active     atomic.Pointer[forwardState]
	broken     bool
	op         sync.Mutex
	pending    *servicePreview // only one short-lived, session-bound approval
	risk       *serviceRisk    // separate, single-use permission to inspect
	wake       chan struct{}
	slots      chan struct{}
	owner      *console
	management atomic.Pointer[serviceInstance]
	// Only tests replace these dependencies, they are never set by a request.
	inspect func(context.Context, forwardSpec, string, string) (string, time.Time, int)
	lookup  func(context.Context, string) (string, error)
}

func newServiceHub(v vault, p *portControl, c *certificates, old *davRelay, lan *managementTLS) *serviceHub {
	h := &serviceHub{v: v, primary: c, lan: lan, ports: p, publicPort: strconv.Itoa(p.syncPort), wake: make(chan struct{}, 1), slots: make(chan struct{}, 32), lookup: net.DefaultResolver.LookupCNAME}
	h.inspect = h.inspectTarget
	// A published host mapping is still reserved if the old relay failed
	// validation or its encrypted configuration could not be opened.
	if port, err := strconv.Atoi(old.port); err == nil && port > 0 && port <= 65535 {
		h.legacyPort = port
	}
	h.active.Store(&forwardState{routes: make(map[string]*serviceInstance)})
	if v.exists(serviceFile) {
		var b forwardBook
		if err := v.load(serviceFile, &b); err != nil || !h.restore(b) {
			h.broken = true
			c.log.note("服务转发异常", "无法安全加载转发规则，请核对私有卷和原项目的地址设置。同步入口仍可独立工作。")
		}
	}
	return h
}

func (h *serviceHub) restore(b forwardBook) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	cfg := h.primary.snapshot()
	if b.Revision == "" || len(b.Rules) > maxForwards {
		return false
	}
	if len(b.Rules) > 0 && (b.NAS != h.ports.nas || b.PublicPort != h.publicPort || b.Base != cfg.Domain || !cfg.valid()) {
		return false
	}
	b.Rules = slices.Clone(b.Rules)
	b.RiskApprovals = maps.Clone(b.RiskApprovals)
	next := &forwardState{book: b, routes: map[string]*serviceInstance{}}
	if b.Management != "" && (!validHost(b.Management) || !slices.Contains(b.ManagementNames, b.Management)) {
		return false
	}
	for i, r := range b.Rules {
		reason := h.validatedPort(r, cfg)
		risk := reason == "risk"
		// A previously eligible sensitive port may now belong to a local
		// listener. Quarantine that entry even with a valid saved approval.
		protected := reason != "" && !risk
		if protected && !slices.Contains(sensitiveServicePorts[:], r.Port) {
			return false
		}
		proof := b.RiskApprovals[r.Domain]
		// An old or changed entry is never authority to expose a sensitive
		// target. Leave it editable, without affecting unrelated services.
		approved := risk && same(proof, b.approval(r, cfg.Zone)) && h.privateTarget(r)
		if !r.Enabled || protected || h.localIdentity(r.Fingerprint) || (risk || proof != "") && !approved {
			r.Enabled = false
			next.book.Rules[i] = r
			delete(next.book.RiskApprovals, r.Domain)
		}
		if slices.Contains(b.ManagementNames, r.Domain) || next.routes[r.Domain] != nil || (r.Scheme == "https" && (len(r.Fingerprint) != 64 || r.Expires.IsZero()) && !(risk && !r.Enabled)) {
			return false
		}
		next.routes[r.Domain] = h.instance(r, nil, false)
	}
	h.active.Store(next)
	return true
}

var sensitiveServicePorts = [...]int{2049, 2375, 2376, 3306, 3389, 5000, 5001, 5005, 5432, 5900, 6379, 9443, 9999}

// The authenticated console uses these deployment-specific restrictions for
// immediate feedback. Inspect, apply and restore always enforce them here.
func (h *serviceHub) portRules() map[int]string {
	p := h.ports
	// This exception list is only for inspected HTTP(S) routes. Never
	// relax the router's direct TCP/UDP rules or the legacy DAV listener.
	rules := map[int]string{80: "http", 443: "https"}
	for _, port := range sensitiveServicePorts {
		rules[port] = "risk"
	}
	rules[5006], rules[p.davLocalPort] = "webdav", "webdav"
	for _, port := range []int{8443, 8445, 18445, h.legacyPort} {
		rules[port] = "reserved"
	}
	rules[18443], rules[p.syncPort] = "sync", "sync"
	rules[18444], rules[p.adminPort] = "admin", "admin"
	delete(rules, 0) // Unconfigured legacy ports.
	return rules
}

func (h *serviceHub) portReason(r forwardSpec) string {
	if r.Port < 1 || r.Port > 65535 {
		return "invalid"
	}
	rule := h.portRules()[r.Port]
	if rule == "http" || rule == "https" {
		if r.Scheme != rule {
			return "protocol"
		}
		return ""
	}
	if rule != "" && !(rule == "webdav" && r.Kind == "webdav") {
		return rule
	}
	if !h.ports.permitted(servicePort{"tcp", r.Port}) {
		return "restricted"
	}
	return ""
}

func (h *serviceHub) validatedPort(r forwardSpec, cfg dnsSettings) string {
	check(cfg.valid() && h.ports.nas != "" && h.ports.syncPort > 1024 && h.ports.syncPort <= 65535, 409, "route_setup")
	check(r.Name != "" && jslen(r.Name) <= 40 && strings.IndexFunc(r.Name, unicode.IsControl) < 0, 422, "route_name")
	label, ok := strings.CutSuffix(r.Domain, "."+cfg.Zone)
	check(ok && dnsLabel.MatchString(label) && validHost(r.Domain) && r.Domain != cfg.Domain, 422, "route_domain")
	check(in(r.Kind, "web", "webdav") && in(r.Scheme, "http", "https") && (r.Kind != "webdav" || (r.Scheme == "https" && !r.WebSocket)), 422, "route_kind")
	// Do not resolve user-supplied names. Only the NAS's own RFC1918 /24,
	// excluding gateway, network and broadcast, is available to the operator.
	ip, err := netip.ParseAddr(r.IP)
	nas, errNAS := netip.ParseAddr(h.ports.nas)
	check(err == nil && errNAS == nil && ip.Is4() && ip.IsPrivate() && ip.String() == r.IP &&
		netip.PrefixFrom(nas, 24).Contains(ip) && ip.As4()[3] > 1 && ip.As4()[3] < 255, 422, "route_target")
	return h.portReason(r)
}

func (h *serviceHub) validate(r forwardSpec, cfg dnsSettings) bool {
	reason := h.validatedPort(r, cfg)
	check(reason == "" || reason == "risk", 422, "route_port", M{"reason": reason})
	return reason == "risk"
}

// Called at startup or with ports.busy held for a local target.
func (h *serviceHub) privateTarget(r forwardSpec) bool {
	if r.IP != h.ports.nas {
		return true
	}
	book := h.ports.book
	idx := book.index(servicePort{"tcp", r.Port})
	return !h.ports.broken && !book.Pending && (idx < 0 || book.Rules[idx].State == "closed")
}

func (h *serviceHub) instance(r forwardSpec, old *serviceInstance, create bool) *serviceInstance {
	s := &serviceInstance{spec: r}
	if old != nil {
		s.cert = old.cert
	} else {
		// File names inside each directory remain compatible with the single-host
		// renewal journal. No domain or path from an HTTP request is used directly.
		dir := filepath.Join(h.v.dir, serviceDirectory(r.Domain))
		child := vault{dir: dir, box: h.v.box}
		if h.v.routes != nil {
			child.journal = h.v.routes.open(r.Domain, create)
		} else {
			must(privateDir(dir))
		}
		c := newCertificates(child, h.primary.log)
		c.label = r.Domain
		c.directory, c.roots, c.dnsTransport, c.pause = h.primary.directory, h.primary.roots, h.primary.dnsTransport, h.primary.pause
		c.accountVault = &h.v
		c.cfg = h.primary.snapshot()
		c.cfg.Domain = r.Domain
		c.init()
		if c.cfg.Domain != r.Domain {
			panic("unexpected forwarding credential")
		}
		if a := c.active.Load(); a != nil && a.domain != r.Domain {
			c.active.Store(nil)
			c.plan = renewal{}
		}
		if !c.active.Load().valid() && c.plan.Delay == 0 {
			c.plan.Next = time.Time{}
		}
		if c.active.Load() == nil {
			c.stage = "等待签发"
		}
		s.cert = c
	}
	s.ctx, s.stop = context.WithCancel(context.Background())
	if !r.Enabled || r.Kind == managementKind {
		return s
	}
	public := net.JoinHostPort(r.Domain, h.publicPort)
	if r.Kind == "webdav" {
		s.dav = &davRelay{certs: s.cert, target: r.target(), port: h.publicPort}
		s.dav.replace(&davBinding{Target: r.target(), Public: public, Fingerprint: r.Fingerprint, Expires: r.Expires})
	} else {
		s.web = newWebRoute(s.ctx, r, public)
	}
	return s
}

func (s *serviceInstance) close() {
	s.stop()
	if s.dav != nil {
		s.dav.replace(nil)
	}
	if s.web != nil {
		s.web.transport.CloseIdleConnections()
	}
}
func (h *serviceHub) close() {
	if s := h.management.Load(); s != nil {
		s.close()
	}
	for _, s := range h.active.Load().routes {
		s.close()
	}
}
func (s *serviceInstance) usable() bool {
	return s.spec.Enabled && s.ctx.Err() == nil && (s.spec.Scheme != "https" || time.Now().Before(s.spec.Expires))
}
func (h *serviceHub) status() M {
	snap := h.active.Load()
	rules := []M{}
	for _, r := range snap.book.Rules {
		s := snap.routes[r.Domain]
		m := M{"spec": r, "public": net.JoinHostPort(r.Domain, h.publicPort), "certificate": s.cert.status(), "ready": s.usable() && s.cert.active.Load().valid()}
		if s.dav != nil {
			if a := s.dav.route.Load(); a != nil {
				m["problem"] = a.problem.Load()
			}
		}
		if s.web != nil {
			m["problem"] = s.web.problem.Load()
		}
		if r.Enabled && r.Scheme == "https" && !time.Now().Before(r.Expires) {
			m["problem"] = "route_pin"
		}
		if !r.Enabled {
			m["cleanup"] = s.cert.pendingTXT()
		}
		rules = append(rules, m)
	}
	return M{"revision": snap.book.Revision, "rules": rules, "broken": h.broken, "limit": maxForwards, "nas": h.ports.nas, "portRules": h.portRules()}
}

func (h *serviceHub) targetPort(port int) bool {
	for _, r := range h.active.Load().book.Rules {
		if r.IP == h.ports.nas && port == r.Port {
			return true
		}
	}
	return false
}

func (h *serviceHub) notify() {
	select {
	case h.wake <- struct{}{}:
	default:
	}
}

func (h *serviceHub) current(s *serviceInstance) bool {
	if s.spec.Kind == managementKind {
		return h.management.Load() == s
	}
	return h.active.Load().routes[s.spec.Domain] == s
}

// One independent loop for additional names. It never holds up issuance or
// renewal of the sync certificate. A disabled route stops serving immediately.
func (h *serviceHub) run(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		snap := h.active.Load()
		rules := snap.book.Rules
		management := h.management.Load()
		if management != nil && management.spec.Domain == snap.book.Management {
			rules = append(slices.Clone(rules), management.spec)
		}
		for _, r := range rules {
			if ctx.Err() != nil {
				return
			}
			s := snap.routes[r.Domain]
			if r.Kind == managementKind {
				s = management
			}
			if s.ctx.Err() != nil || !h.current(s) {
				continue
			}
			c := s.cert
			cfg := h.primary.snapshot()
			if cfg.Domain != snap.book.Base || !cfg.valid() {
				continue
			}
			cfg.Domain = r.Domain
			c.mu.Lock()
			if c.busy || s.ctx.Err() != nil || !h.current(s) || time.Now().Before(c.plan.Next) || (!r.Enabled && !c.pendingTXT()) {
				c.mu.Unlock()
				continue
			}
			c.busy = true
			c.cfg = cfg
			c.mu.Unlock()
			work, cancel := context.WithCancel(ctx)
			unlink := context.AfterFunc(s.ctx, cancel)
			var ok bool
			if r.Enabled {
				ok = c.check(work, cfg)
			} else {
				cli, err := c.dnsClient(cfg)
				ok = err == nil && c.cleanup(cli)
				if ok {
					c.progress("挑战清理完成", "服务已停用。")
				} else {
					c.progress("清理 TXT 失败", "请核对删除权限，下次仅重试原记录。")
				}
			}
			unlink()
			cancel()
			c.finish(ok)
			if s.ctx.Err() != nil && !c.pendingTXT() && !c.active.Load().valid() {
				c.mu.Lock()
				c.plan = renewal{}
				c.mu.Unlock()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-h.wake:
		}
	}
}

func (c *certificates) pendingTXT() bool {
	files, err := c.v.certificateNames()
	if err != nil {
		return true
	}
	for _, f := range files {
		if strings.HasSuffix(f, ".pending") {
			return true
		}
	}
	return false
}

var errNoService = errors.New("unknown or disabled service")

func (h *serviceHub) get(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := strings.ToLower(hello.ServerName)
	if s := h.management.Load(); s != nil && name == s.spec.Domain {
		if h.owner == nil || !s.usable() || !slices.Contains(hello.SupportedVersions, tls.VersionTLS13) {
			return nil, errNoService
		}
		return s.cert.get(hello)
	}
	if a := h.primary.active.Load(); a != nil && name == a.domain {
		return h.primary.get(hello)
	}
	s := h.active.Load().routes[name]
	if s == nil || !s.usable() {
		return nil, errNoService
	}
	return s.cert.get(hello)
}

// Verify the HTTP authority again on every request, including requests on
// keep-alive and multiplexed connections established before a revocation.
func (h *serviceHub) handler(syncHandler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.URL.IsAbs() || r.URL.Host != "" || r.Method == "CONNECT" {
			w.WriteHeader(421)
			return
		}
		name := strings.ToLower(r.TLS.ServerName)
		want := net.JoinHostPort(name, h.publicPort)
		if s := h.management.Load(); s != nil && name == s.spec.Domain {
			if h.owner == nil || !s.usable() || !s.cert.active.Load().valid() || r.TLS.Version < tls.VersionTLS13 || r.Host != want {
				w.WriteHeader(http.StatusMisdirectedRequest)
				return
			}
			h.owner.serveRemote(w, r, s)
			return
		}
		if a := h.primary.active.Load(); a.valid() && name == a.domain {
			if !(strings.EqualFold(r.Host, want) || strings.EqualFold(r.Host, name)) {
				w.WriteHeader(421)
				return
			}
			syncHandler.ServeHTTP(w, r)
			return
		}
		s := h.active.Load().routes[name]
		if s == nil || !s.usable() || !s.cert.active.Load().valid() || !strings.EqualFold(r.Host, want) {
			w.WriteHeader(421)
			return
		}
		select {
		case h.slots <- struct{}{}:
			defer func() { <-h.slots }()
		default:
			w.WriteHeader(503)
			return
		}
		// File uploads and streaming responses need longer per-request deadlines
		// than the sync API. These affect only the current stream.
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(4 * time.Hour))
		_ = rc.SetWriteDeadline(time.Now().Add(4 * time.Hour))
		if s.dav != nil {
			s.dav.ServeHTTP(w, r)
			return
		}
		s.web.ServeHTTP(w, r)
	})
}

// Validation and confirmation are two separate requests. The approved target
// comes only from this short-lived server-side preview, never from the submit.
type servicePreview struct {
	ticket, owner, revision string
	scope                   string
	risk                    bool
	expires                 time.Time
	rule                    forwardSpec
	dns                     string
}

func (h *serviceHub) commit(r forwardSpec, remove, riskApproved bool) {
	current := h.active.Load()
	b := current.book
	b.Rules = slices.Clone(b.Rules)
	b.Revision = secret(16)
	b.NAS = h.ports.nas
	b.PublicPort = h.publicPort
	cfg := h.primary.snapshot()
	b.Base = cfg.Domain
	b.RiskApprovals = maps.Clone(b.RiskApprovals)
	delete(b.RiskApprovals, r.Domain)
	if r.Enabled {
		check(h.validate(r, cfg) == riskApproved, 409, "route_stale")
		if riskApproved {
			if b.RiskApprovals == nil {
				b.RiskApprovals = make(map[string]string)
			}
			b.RiskApprovals[r.Domain] = b.approval(r, cfg.Zone)
		}
	}
	idx := slices.IndexFunc(b.Rules, func(x forwardSpec) bool { return x.Domain == r.Domain })
	next := &forwardState{book: b, routes: map[string]*serviceInstance{}}
	for name, s := range current.routes {
		if name != r.Domain {
			next.routes[name] = s
		}
	}
	old := current.routes[r.Domain]
	if remove {
		check(idx >= 0 && !b.Rules[idx].Enabled, 409, "route_stale")
		old.cert.mu.Lock()
		defer old.cert.mu.Unlock()
		check(!old.cert.busy, 409, "issuing")
		check(!old.cert.pendingTXT(), 409, "route_cleanup")
		next.book.Rules = slices.Delete(b.Rules, idx, idx+1)
	} else {
		if idx < 0 {
			next.book.Rules = append(b.Rules, r)
		} else {
			next.book.Rules[idx] = r
		}
		next.routes[r.Domain] = h.instance(r, old, true)
	}
	if err := h.v.save(serviceFile, next.book); err != nil {
		if s := next.routes[r.Domain]; s != nil {
			s.close()
		}
		must(err)
	}
	h.active.Store(next)
	if old != nil {
		old.close()
	}
	h.clearReviews()
	h.notify()
}

func (c *console) serviceAction(r *http.Request, b M) M {
	h := c.services
	c.mu.Lock()
	defer c.mu.Unlock()
	owner := c.authorize(r, true)
	check(h.op.TryLock(), 409, "route_busy")
	defer h.op.Unlock()
	check(!h.broken && (h.v.routes == nil || h.v.routes.healthy()), 409, "route_storage")
	snap := h.active.Load()
	revision, ok := b["revision"].(string)
	check(ok && revision == snap.book.Revision, 409, "route_stale")
	op := str(b["operation"])
	for k := range b {
		if k == "operation" || k == "revision" {
			continue
		}
		switch op {
		case "inspect":
			check(in(k, "name", "subdomain", "kind", "scheme", "ip", "port", "websocket", "manualDNS", "editing", "riskTicket", "riskConfirmed"), 422, "invalid")
		case "cancelRisk":
			check(k == "riskTicket", 422, "invalid")
		case "apply":
			check(in(k, "ticket", "confirmed", "plainConfirmed"), 422, "invalid")
		case "disable", "remove", "renew":
			check(in(k, "domain", "confirmed"), 422, "invalid")
		default:
			check(false, 422, "invalid")
		}
	}
	if op == "cancelRisk" {
		p := h.risk
		check(p != nil && same(p.owner, owner) && same(p.ticket, str(b["riskTicket"])), 409, "route_stale")
		h.risk = nil
		return M{"ok": true}
	}
	if in(op, "disable", "remove", "renew") {
		s := snap.routes[str(b["domain"])]
		check(s != nil, 409, "route_stale")
		spec := s.spec
		if op == "renew" {
			check(s.usable() || (!spec.Enabled && s.cert.pendingTXT()), 409, "route_stale")
			s.cert.retry()
			h.notify()
			return M{"ok": true}
		}
		check(b["confirmed"] == true, 422, "confirm")
		check(spec.Enabled == (op == "disable"), 409, "route_stale")
		spec.Enabled = false
		h.commit(spec, op == "remove", false)
		c.log.note("服务转发", spec.Domain+map[string]string{"disable": " 已停用，其他域名继续工作。", "remove": " 已移除，保留 DNS 记录。"}[op])
		return M{"ok": true}
	}
	check(op == "inspect" || op == "apply", 422, "invalid")
	cfg := c.certs.snapshot()
	a := c.certs.active.Load()
	check(cfg.valid() && a.valid() && cfg.Domain == a.domain, 409, "route_setup")
	var spec forwardSpec
	var pin string
	var preview *servicePreview
	if op == "inspect" {
		label := strings.ToLower(strings.TrimSpace(str(b["subdomain"])))
		check(integer(b["port"]) && num(b["port"]) >= 1 && num(b["port"]) <= 65535, 422, "route_port", M{"reason": "invalid"})
		spec = forwardSpec{Name: strings.TrimSpace(str(b["name"])), Domain: label + "." + cfg.Zone, Kind: str(b["kind"]), IP: strings.TrimSpace(str(b["ip"])), Port: int(num(b["port"])), Scheme: str(b["scheme"]), WebSocket: b["websocket"] == true, ManualDNS: b["manualDNS"] == true, Enabled: true}
		editing := str(b["editing"])
		if editing == "" {
			check(snap.routes[spec.Domain] == nil, 409, "route_duplicate")
			check(len(snap.routes) < maxForwards, 409, "route_limit")
		} else {
			check(editing == spec.Domain && snap.routes[editing] != nil, 409, "route_stale")
		}
	} else {
		p := h.pending
		check(p != nil && same(p.owner, owner) && same(p.ticket, str(b["ticket"])) && p.revision == revision && time.Now().Before(p.expires), 409, "route_stale")
		check(b["confirmed"] == true && (p.rule.Scheme != "http" || b["plainConfirmed"] == true), 422, "confirm")
		spec = p.rule
		preview = p
		pin = spec.Fingerprint
	}
	check(!slices.Contains(snap.book.ManagementNames, spec.Domain), 409, "remote_reserved")
	risk := h.validate(spec, cfg)
	// Keep target ports private. The separate router workflow is serialized
	// with the commit, not with normal sync or list requests.
	if spec.IP == h.ports.nas {
		check(h.ports.busy.TryLock(), 409, "port_busy")
		defer h.ports.busy.Unlock()
		check(h.privateTarget(spec), 409, "route_exposed")
	}
	scope := h.reviewScope(cfg)
	var until time.Time
	if op == "inspect" {
		until = h.authorizeInspection(b, owner, scope, spec, risk)
	} else {
		check(preview.risk == risk && same(preview.scope, scope), 409, "route_stale")
		if risk {
			// A failed activation cannot reuse its permission to probe.
			until = preview.expires
			h.pending = nil
		}
	}
	// Recheck the session between the upstream, DNS lookup and optional
	// CNAME write. A logout during a probe must stop the subsequent steps.
	network := func(call func()) {
		func() { c.mu.Unlock(); defer c.mu.Lock(); call() }()
		check(c.authorize(r, false) == owner && h.active.Load() == snap && c.certs.snapshot() == cfg, 409, "route_stale")
		check(!risk || time.Now().Before(until) && same(scope, h.reviewScope(cfg)), 409, "route_stale")
	}
	var plan string
	var code int
	network(func() {
		spec.Fingerprint, spec.Expires, code = h.inspect(r.Context(), spec, net.JoinHostPort(spec.Domain, h.publicPort), pin)
	})
	check(!h.localIdentity(spec.Fingerprint), 422, "route_port", M{"reason": "self"})
	network(func() { plan = h.dnsPlan(r.Context(), spec, cfg) })
	if op == "inspect" {
		if !risk {
			until = time.Now().Add(10 * time.Minute)
		}
		p := &servicePreview{ticket: secret(24), owner: owner, revision: revision, scope: scope, risk: risk, rule: spec, expires: until, dns: plan}
		h.pending = p
		return M{"ticket": p.ticket, "spec": spec, "dns": plan, "status": code, "public": net.JoinHostPort(spec.Domain, h.publicPort), "base": cfg.Domain, "sensitive": risk}
	}
	if plan == "add" {
		check(preview.dns == "add", 409, "route_stale")
		network(func() { h.addCNAME(spec, cfg) })
	}
	spec.Checked = time.Now().UTC()
	h.commit(spec, false, risk)
	c.log.note("服务转发", spec.Domain+" 的内网目标与解析已核对，证书有效后启用。")
	return M{"ok": true, "domain": spec.Domain}
}
