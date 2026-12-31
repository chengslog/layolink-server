package main

import (
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"strings"
	"time"
)

var errServiceSelf = errors.New("forwarding to a local LayoLink listener")

// Known ports are denied before connecting. For unadvertised TLS aliases,
// reject our own certificates during the handshake, before sending even the
// anonymous HTTP request. A different certificate is not proof of safety.
func (h *serviceHub) localIdentity(pin string) bool {
	if pin == "" {
		return false
	}
	matches := func(pair *tls.Certificate) bool {
		return pair != nil && len(pair.Certificate) > 0 && strings.EqualFold(pin, fmt.Sprintf("%X", sha256.Sum256(pair.Certificate[0])))
	}
	if h.lan != nil && matches(h.lan.current.Load()) {
		return true
	}
	if h.primary != nil {
		if a := h.primary.active.Load(); a != nil && matches(&a.pair) {
			return true
		}
	}
	if s := h.management.Load(); s != nil {
		if a := s.cert.active.Load(); a != nil && matches(&a.pair) {
			return true
		}
	}
	return false
}

func (h *serviceHub) inspectionTransport(target, pin string) *http.Transport {
	t := davTransport(target, pin)
	verify := t.TLSClientConfig.VerifyConnection
	t.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := verify(cs); err != nil {
			return err
		}
		if h.localIdentity(fmt.Sprintf("%X", sha256.Sum256(cs.PeerCertificates[0].Raw))) {
			return errServiceSelf
		}
		return nil
	}
	return t
}

// This is permission for one inspection and its matching application only.
// The random ticket is held in memory, not in the encrypted route book.
type serviceRisk struct {
	ticket, owner, scope, draft string
	until                       time.Time
}

func (h *serviceHub) clearReviews() {
	h.pending = nil
	h.risk = nil
}

// A configuration change invalidates an in-progress review, even when the
// draft and the forwarding book revision have not changed. Do not retain
// copies of the provider credentials in the review or return them to clients.
func (h *serviceHub) reviewScope(cfg dnsSettings) string {
	p := h.ports
	return hash(encode(A{cfg, p.nas, p.adminPort, p.syncPort, p.davLocalPort, h.legacyPort, h.publicPort, h.portRules()}))
}

// A saved approval binds the exact checked rule (including pin, check time
// and state) to this deployment. Authentication is provided by vault.save,
// not the hash. Rotating DNS credentials does not invalidate live services.
func (b forwardBook) approval(r forwardSpec, zone string) string {
	return hash(encode(A{"service-risk/v1", b.NAS, b.Base, zone, b.PublicPort, r}))
}

func (h *serviceHub) authorizeInspection(b M, owner, scope string, spec forwardSpec, risk bool) time.Time {
	_, ticket := b["riskTicket"]
	_, confirmed := b["riskConfirmed"]
	if !risk {
		check(!ticket && !confirmed, 422, "invalid")
		h.clearReviews()
		return time.Time{}
	}
	// Bind every original request field, including operation, revision,
	// editing identity, optional flags and the exact pre-normalization input.
	fields := maps.Clone(b)
	delete(fields, "riskTicket")
	delete(fields, "riskConfirmed")
	draft := hash(encode(fields))
	if !ticket && !confirmed {
		h.clearReviews()
		p := &serviceRisk{ticket: secret(24), owner: owner, scope: scope, draft: draft, until: time.Now().Add(5 * time.Minute)}
		h.risk = p
		// No target, resolver or provider traffic before explicit consent.
		check(false, 422, "route_port", M{"reason": "risk", "risk": M{
			"ticket": p.ticket, "expires": p.until, "target": spec.Scheme + "://" + spec.target(),
			"public":  "https://" + net.JoinHostPort(spec.Domain, h.publicPort) + "/",
			"warning": "此端口常用于管理或数据服务。启用后，互联网用户可访问整个目标服务。叠应不会替目标验证来访者身份，请先核对目标自身的登录验证和访问控制。",
		}})
	}
	p := h.risk
	check(p != nil && same(owner, p.owner) && same(p.ticket, str(b["riskTicket"])), 409, "route_stale")
	h.risk = nil // consume before any probe, including failed attempts
	check(b["riskConfirmed"] == true, 422, "confirm")
	check(same(draft, p.draft) && same(scope, p.scope) && time.Now().Before(p.until), 409, "route_stale")
	return p.until
}
