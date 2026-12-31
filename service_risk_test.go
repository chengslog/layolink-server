package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func sensitiveRule() M {
	r := draftRule("photos")
	r["scheme"], r["port"], r["websocket"] = "https", 9443, false
	return r
}

func riskConsent(t *testing.T, api serviceAPI, draft M) M {
	t.Helper()
	resp := api("services", draft, "route_port")
	risk := obj(resp["risk"])
	if resp["reason"] != "risk" || resp["ticket"] != nil || len(str(risk["ticket"])) != 48 ||
		risk["target"] != fmt.Sprintf("%s://%s:%d", draft["scheme"], draft["ip"], draft["port"]) ||
		risk["public"] != "https://"+str(draft["subdomain"])+".example.test:18443/" ||
		!strings.Contains(str(risk["warning"]), "访问控制") || !strings.Contains(str(risk["warning"]), "互联网") {
		t.Fatal("missing risk notice or wrong target")
	}
	res := maps.Clone(draft)
	res["riskTicket"], res["riskConfirmed"] = risk["ticket"], true
	return res
}

func TestServiceRiskBeforeNetwork(t *testing.T) {
	c, f, api, _, _ := serviceDemo(t)
	h := c.services
	other := serviceLogin(t, c)
	h.inspect = func(context.Context, forwardSpec, string, string) (string, time.Time, int) {
		t.Fatal("unauthorized upstream probe")
		return "", time.Time{}, 0
	}
	h.lookup = func(context.Context, string) (string, error) {
		t.Fatal("unauthorized resolver request")
		return "", nil
	}
	r := sensitiveRule()
	for _, port := range []int{2049, 2375, 2376, 3306, 3389, 5000, 5001, 5005, 5432, 5900, 6379, 9443, 9999} {
		r["port"] = port
		riskConsent(t, api, r)
	}
	r = sensitiveRule()
	consent := riskConsent(t, api, r)
	cancel := M{"operation": "cancelRisk", "riskTicket": consent["riskTicket"]}
	other("services", consent, "route_stale")
	other("services", cancel, "route_stale")
	api("services", cancel, "")
	api("services", consent, "route_stale")
	api("services", cancel, "route_stale")
	for _, flag := range []any{nil, false, "true", 1} {
		a := riskConsent(t, api, r)
		a["riskConfirmed"] = flag
		api("services", a, "confirm")
		a["riskConfirmed"] = true
		api("services", a, "route_stale")
	}
	a := maps.Clone(r)
	a["riskConfirmed"] = true
	api("services", a, "route_stale")
	a["riskTicket"] = "invented"
	api("services", a, "route_stale")
	for _, key := range []string{"confirmed", "riskApprovals", "riskApproved", "ticket", "enabled"} {
		a := maps.Clone(r)
		a[key] = true
		api("services", a, "invalid")
	}
	for key, value := range (M{"name": "changed", "subdomain": "other", "kind": "webdav", "port": 5001, "ip": "192.168.7.22", "scheme": "http", "manualDNS": true, "websocket": true}) {
		a := riskConsent(t, api, r)
		a[key] = value
		api("services", a, "route_stale")
	}
	for key, value := range (M{"port": 8888, "ip": "127.0.0.1", "editing": "photos.example.test", "revision": "different"}) {
		a := riskConsent(t, api, r)
		a[key] = value
		api("services", a, map[string]string{"port": "invalid", "ip": "route_target", "editing": "route_stale", "revision": "route_stale"}[key])
	}
	a = riskConsent(t, api, r)
	h.risk.until = time.Now()
	api("services", a, "route_stale")
	a = riskConsent(t, api, r)
	h.legacyPort = 28445
	api("services", a, "route_stale")
	a = riskConsent(t, api, r)
	riskConsent(t, api, r)
	api("services", a, "route_stale")
	a = riskConsent(t, api, r)
	c.ports.book.Pending = true
	api("services", a, "route_exposed")
	c.ports.book.Pending = false
	a = riskConsent(t, api, r)
	api("logout", M{}, "")
	api("services", a, "login_required")
	if h.pending != nil || f.aliasAdds != 0 || h.v.exists(serviceFile) || len(h.active.Load().routes) != 0 {
		t.Fatal("risk warning created a preview, write or route")
	}
}

func TestServiceRiskSelfAndDedicatedOverrides(t *testing.T) {
	c, _, api, _, _ := serviceDemo(t)
	h := c.services
	h.inspect = func(context.Context, forwardSpec, string, string) (string, time.Time, int) {
		t.Fatal("protected port reached probe")
		return "", time.Time{}, 0
	}
	reject := func(a M, reason string) {
		t.Helper()
		res := api("services", a, "route_port")
		if res["reason"] != reason || res["risk"] != nil {
			t.Fatal("protected listener offered consent", reason)
		}
	}
	for _, ip := range []string{c.ports.nas, "192.168.7.23"} {
		for _, kind := range []string{"web", "webdav"} {
			r := sensitiveRule()
			r["ip"], r["kind"] = ip, kind
			a := riskConsent(t, api, r)
			c.ports.adminPort = 9443
			reject(a, "admin")
			c.ports.adminPort, c.ports.syncPort = 18444, 9443
			reject(a, "sync")
			c.ports.syncPort, h.legacyPort = 18443, 9443
			reject(a, "reserved")
			h.legacyPort = 0
			for port, reason := range map[int]string{18443: "sync", 18444: "admin", 8443: "reserved", 8445: "reserved", 18445: "reserved", 22: "restricted", 80: "protocol"} {
				a["port"] = port
				reject(a, reason)
			}
		}
	}
	r := sensitiveRule()
	r["port"] = 5006
	reject(r, "webdav")
	c.ports.davLocalPort = 15006
	r["port"] = 15006
	reject(r, "webdav")
	old := &davRelay{port: "9443", issue: "invalid"}
	reopened := newServiceHub(c.v, c.ports, c.certs, old, nil)
	defer reopened.close()
	if reopened.portRules()[9443] != "reserved" || c.ports.permitted(servicePort{"tcp", 9443}) || c.ports.permitted(servicePort{"udp", 9443}) {
		t.Fatal("legacy mapping or direct firewall rules weakened")
	}
}

func TestServiceRiskReviewAndRestart(t *testing.T) {
	c, f, api, _, _ := serviceDemo(t)
	h := c.services
	api("services", approveRule(api("services", draftRule("ordinary"), "")), "")
	probes := 0
	inspect := h.inspect
	h.inspect = func(ctx context.Context, r forwardSpec, public, pin string) (string, time.Time, int) {
		probes++
		return inspect(ctx, r, public, pin)
	}
	r := sensitiveRule()
	inspectOnce := func() M {
		t.Helper()
		consent := riskConsent(t, api, r)
		before := probes
		p := api("services", consent, "")
		api("services", consent, "route_stale")
		if probes != before+1 || p["sensitive"] != true || p["status"] != float64(401) || h.risk != nil || h.pending == nil || len(str(obj(p["spec"])["fingerprint"])) != 64 {
			t.Fatal("wrong sensitive inspection or ticket reuse")
		}
		return approveRule(p)
	}
	a := inspectOnce()
	serviceLogin(t, c)("services", a, "route_stale")
	a["port"] = 8888
	api("services", a, "invalid")
	delete(a, "port")
	a["confirmed"] = false
	api("services", a, "confirm")
	a["confirmed"] = true
	h.pending.expires = time.Now()
	api("services", a, "route_stale")
	if probes != 1 || f.aliasAdds != 1 {
		t.Fatal("expired, altered or foreign activation probed or wrote")
	}
	a = inspectOnce()
	c.ports.adminPort = 9443
	res := api("services", a, "route_port")
	if res["reason"] != "admin" || res["risk"] != nil || probes != 2 {
		t.Fatal("risk overrode admin after preview")
	}
	c.ports.adminPort = 18444
	a = inspectOnce()
	h.legacyPort = 28445
	api("services", a, "route_stale")
	if probes != 3 {
		t.Fatal("cross-configuration approval")
	}
	a = inspectOnce()
	api("services", a, "")
	api("services", a, "route_stale")
	const domain = "photos.example.test"
	if probes != 5 || f.aliasAdds != 2 || !h.active.Load().routes[domain].usable() {
		t.Fatal("activation did not probe exactly twice")
	}
	var book forwardBook
	must(c.v.load(serviceFile, &book))
	if len(book.RiskApprovals) != 1 || book.RiskApprovals[domain] == "" || strings.Contains(encode(h.status()), book.RiskApprovals[domain]) {
		t.Fatal("missing or exposed durable binding")
	}
	reopen := func(enabled bool) {
		t.Helper()
		reloaded := newServiceHub(c.v, c.ports, c.certs, c.dav, nil)
		defer reloaded.close()
		s := reloaded.active.Load()
		if reloaded.broken || len(s.routes) != 2 || !s.routes["ordinary.example.test"].usable() || s.routes[domain].usable() != enabled || (s.routes[domain].web != nil) != enabled {
			t.Fatal("incorrect restore of independent and sensitive routes")
		}
		if reloaded.risk != nil || reloaded.pending != nil {
			t.Fatal("restarted review")
		}
	}
	reopen(true)
	c.ports.adminPort = 9443
	reopen(false)
	c.ports.adminPort = 18444
	c.ports.book.Pending = true
	reopen(false)
	c.ports.book.Pending = false
	for _, change := range []string{"missing", "forged", "address", "identity", "domain", "flags", "name"} {
		b := book
		b.Rules = slices.Clone(book.Rules)
		b.RiskApprovals = maps.Clone(book.RiskApprovals)
		switch change {
		case "missing":
			b.RiskApprovals = nil
		case "forged":
			b.RiskApprovals[domain] = strings.Repeat("0", 64)
		case "address":
			b.Rules[1].IP = "192.168.7.22"
		case "identity":
			b.Rules[1].Fingerprint = strings.Repeat("1", 64)
		case "domain":
			b.Rules[1].Domain = "other.example.test"
			b.RiskApprovals["other.example.test"] = b.RiskApprovals[domain]
		case "flags":
			b.Rules[1].WebSocket = true
		case "name":
			b.Rules[1].Name = "updated"
		}
		must(c.v.save(serviceFile, b))
		reloaded := newServiceHub(c.v, c.ports, c.certs, c.dav, nil)
		s := reloaded.active.Load()
		if reloaded.broken || len(s.routes) != 2 || !s.routes["ordinary.example.test"].usable() || s.routes[b.Rules[1].Domain].usable() || s.book.Rules[1].Enabled || s.routes[b.Rules[1].Domain].web != nil {
			t.Fatal("unsafe restart", change)
		}
		reloaded.close()
	}
	must(c.v.save(serviceFile, book))
	r["editing"] = domain
	r["name"] = "更新后的相册"
	edit := inspectOnce()
	api("services", M{"operation": "disable", "confirmed": true, "domain": domain}, "")
	api("services", edit, "route_stale")
	if len(h.active.Load().book.RiskApprovals) != 0 {
		t.Fatal("disable retained approval")
	}
	reopen(false)
	api("services", inspectOnce(), "")
	reopen(true)
	if f.aliasAdds != 2 || h.active.Load().routes[domain].spec.Name != r["name"] {
		t.Fatal("reactivation mutated DNS or ignored edits")
	}
}

func TestServiceSelfAliasRejectedBeforeHTTP(t *testing.T) {
	c, f, api, _, _ := serviceDemo(t)
	h := c.services
	var requests atomic.Int32
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer site.Close()
	h.lan = new(managementTLS)
	h.lan.current.Store(&site.TLS.Certificates[0])
	loopbackServices(h, f, site.Listener.Addr().String(), site.Listener.Addr().String())
	for _, kind := range []string{"web", "webdav"} {
		r := sensitiveRule()
		r["kind"] = kind
		res := api("services", riskConsent(t, api, r), "route_port")
		if res["reason"] != "self" || res["risk"] != nil {
			t.Fatal("local TLS alias accepted")
		}
	}
	if requests.Load() != 0 || h.pending != nil || f.aliasAdds != 0 || c.v.exists(serviceFile) {
		t.Fatal("local alias received HTTP or was stored")
	}
	syncPin := fmt.Sprintf("%X", sha256.Sum256(c.certs.active.Load().pair.Certificate[0]))
	if !h.localIdentity(syncPin) || h.localIdentity(strings.Repeat("F", 64)) {
		t.Fatal("unexpected public certificate classification")
	}
}

func TestServiceRiskTLSAndPlaintextRemainSeparate(t *testing.T) {
	c, _, api, _, _ := serviceDemo(t)
	r := sensitiveRule()
	r["scheme"] = "http"
	r["manualDNS"] = true
	r["subdomain"] = "manual"
	p := api("services", riskConsent(t, api, r), "")
	a := approveRule(p)
	delete(a, "plainConfirmed")
	api("services", a, "confirm")
	a["plainConfirmed"] = true
	api("services", a, "")
	if !c.services.active.Load().routes["manual.example.test"].usable() {
		t.Fatal("confirmed HTTP was not activated")
	}
}

func TestServiceRiskInterruptedProbe(t *testing.T) {
	c, f, api, _, _ := serviceDemo(t)
	r := sensitiveRule()
	r["subdomain"], r["manualDNS"] = "manual", true
	a := riskConsent(t, api, r)
	h := c.services
	h.inspect = func(context.Context, forwardSpec, string, string) (string, time.Time, int) {
		api("logout", M{}, "")
		return strings.Repeat("1", 64), time.Now().Add(time.Hour), 401
	}
	h.lookup = func(context.Context, string) (string, error) {
		t.Fatal("logout during probe still allowed DNS lookup")
		return "", nil
	}
	api("services", a, "login_required")
	if h.risk != nil || h.pending != nil || f.aliasAdds != 0 || c.v.exists(serviceFile) {
		t.Fatal("revoked review remained usable")
	}
}

func TestServiceRiskDraftAndFailedProbe(t *testing.T) {
	c, f, api, _, _ := serviceDemo(t)
	r := sensitiveRule()
	h := c.services
	for _, change := range []M{{"name": " 相册 "}, {"manualDNS": false}, {"subdomain": "PHOTOS"}} {
		a := riskConsent(t, api, r)
		maps.Copy(a, change)
		api("services", a, "route_stale")
	}
	consent := riskConsent(t, api, r)
	p := api("services", consent, "")
	h.inspect = func(context.Context, forwardSpec, string, string) (string, time.Time, int) {
		check(false, 502, "route_offline")
		return "", time.Time{}, 0
	}
	api("services", approveRule(p), "route_offline")
	api("services", approveRule(p), "route_stale")
	api("services", consent, "route_stale")
	if f.aliasAdds != 0 || c.v.exists(serviceFile) {
		t.Fatal("failed approval caused a write")
	}
}
