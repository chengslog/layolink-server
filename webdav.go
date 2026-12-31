package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Both ends are deployment settings. Neither the LAN API nor a WebDAV request
// can supply a host, a URL, a port or a path prefix for an upstream connection.
const davFile = "webdav"
const davListenPort = "8445"

type davBinding struct {
	Revision, Target, Public, Fingerprint string
	Expires                               time.Time
}

type davRelay struct {
	certs               *certificates
	target, port, issue string
	binding             davBinding // guarded by console.mu after startup
	route               atomic.Pointer[davRoute]
}

func newDAV(v vault, p *portControl, certs *certificates) *davRelay {
	d := &davRelay{certs: certs, port: os.Getenv("WEBDAV_PORT")}
	if d.port == "" {
		d.issue = "unmapped"
		return d
	}
	local := env("WEBDAV_NAS_PORT", "5006")
	validPort := func(s string) bool {
		n, err := strconv.Atoi(s)
		return err == nil && strconv.Itoa(n) == s && n > 1024 && p.permitted(servicePort{"tcp", n}) && !in(s, "8443", davListenPort, "5000", "5001", "5005")
	}
	if p.nas == "" || !validPort(d.port) || !validPort(local) || local == d.port || p.adminPort == 8445 {
		d.issue = "invalid"
		return d
	}
	d.target = net.JoinHostPort(p.nas, local)
	p.davLocalPort, _ = strconv.Atoi(local)
	if v.exists(davFile) {
		var b davBinding
		if v.load(davFile, &b) != nil || b.Revision == "" {
			d.issue = "storage"
			return d
		}
		d.binding = b
		host, port, err := net.SplitHostPort(b.Public)
		if b.Target == d.target && err == nil && port == d.port && validHost(host) && len(b.Fingerprint) == 64 {
			d.replace(&b)
		}
	}
	return d
}

func (d *davRelay) replace(b *davBinding) {
	var next *davRoute
	if b != nil {
		next = newDAVRoute(*b)
	}
	if old := d.route.Swap(next); old != nil {
		old.stop()
		old.transport.CloseIdleConnections()
	}
}

func (d *davRelay) authority() string {
	if a := d.certs.active.Load(); a.valid() && d.port != "" {
		return net.JoinHostPort(a.domain, d.port)
	}
	return ""
}

func (d *davRelay) get(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	route := d.route.Load()
	if route == nil || time.Now().After(route.binding.Expires) || !strings.EqualFold(net.JoinHostPort(hello.ServerName, d.port), route.binding.Public) {
		return nil, errors.New("WebDAV disabled")
	}
	return d.certs.get(hello)
}

func (d *davRelay) status() M {
	m := M{"issue": d.issue, "port": d.port, "target": d.target, "public": d.authority(), "revision": d.binding.Revision, "enabled": d.binding.Target != "", "ready": false}
	if d.binding.Target != "" {
		m["fingerprint"] = d.binding.Fingerprint
		m["expires"] = d.binding.Expires
		if route := d.route.Load(); route != nil && route.binding.Public == m["public"] && time.Now().Before(route.binding.Expires) {
			m["ready"] = true
			m["problem"] = route.problem.Load()
		}
	}
	return m
}

var errDAVPin = errors.New("WebDAV certificate mismatch")

// UGOS often presents a self-signed certificate without an IP SAN. Discovery
// sends only an anonymous Depth: 0 PROPFIND. All subsequent traffic uses the
// exact operator-approved leaf and checks validity before any HTTP bytes.
func davTransport(target, pin string) *http.Transport {
	dialer := &net.Dialer{Timeout: 6 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != target {
				return nil, errDAVPin
			}
			return dialer.DialContext(ctx, "tcp4", target)
		},
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12,
			InsecureSkipVerify: true, // Replaced by explicit leaf verification below.
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errDAVPin
				}
				leaf := cs.PeerCertificates[0]
				now := time.Now()
				if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || (pin != "" && !same(pin, fmt.Sprintf("%X", sha256.Sum256(leaf.Raw)))) {
					return errDAVPin
				}
				return nil
			},
		},
		DisableCompression: true, MaxConnsPerHost: 16, MaxIdleConnsPerHost: 4, IdleConnTimeout: 30 * time.Second,
		TLSHandshakeTimeout: 6 * time.Second, ExpectContinueTimeout: time.Second, ResponseHeaderTimeout: 2 * time.Minute, MaxResponseHeaderBytes: 64 << 10,
	}
}

func (d *davRelay) inspect(ctx context.Context, public string, tr *http.Transport) davBinding {
	ctx, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, "PROPFIND", "https://"+d.target+"/", nil)
	must(err)
	req.Header.Set("Depth", "0")
	// RoundTrip never follows redirects and has no cookie jar or proxy.
	resp, err := tr.RoundTrip(req)
	check(!errors.Is(err, errServiceSelf), 422, "route_port", M{"reason": "self"})
	check(!errors.Is(err, errDAVPin), 502, "dav_pin")
	check(err == nil, 502, "dav_offline")
	defer resp.Body.Close()
	check(resp.StatusCode == http.StatusUnauthorized && davChallenge(resp.Header), 502, "dav_login")
	leaf := resp.TLS.PeerCertificates[0]
	return davBinding{Revision: secret(16), Target: d.target, Public: public, Fingerprint: fmt.Sprintf("%X", sha256.Sum256(leaf.Raw)), Expires: leaf.NotAfter}
}

func davChallenge(h http.Header) bool {
	for _, value := range h.Values("WWW-Authenticate") {
		scheme, _, _ := strings.Cut(strings.TrimSpace(value), " ")
		if in(strings.ToLower(scheme), "basic", "digest") {
			return true
		}
	}
	return false
}

func (c *console) davAction(r *http.Request, b M) M {
	d := c.dav
	c.mu.Lock()
	defer c.mu.Unlock()
	op := str(b["operation"])
	guard := func() {
		c.authorize(r, true)
		check(d.issue == "", 409, "dav_setup")
		check(b["revision"] == d.binding.Revision, 409, "dav_stale")
	}
	guard()
	for k := range b {
		check(in(k, "operation", "revision", "public", "fingerprint", "confirmed"), 422, "invalid")
	}
	if op == "disable" {
		check(b["confirmed"] == true, 422, "confirm")
		next := davBinding{Revision: secret(16)}
		must(c.v.save(davFile, next))
		d.replace(nil)
		d.binding = next
		c.log.note("WebDAV", "已停用转发。路由器规则需在防火墙中单独关闭。")
		return M{"ok": true}
	}
	check(in(op, "inspect", "enable"), 422, "invalid")
	public := d.authority()
	check(public != "" && b["public"] == public, 409, "dav_certificate")
	var pin string
	if op == "enable" {
		pin = str(b["fingerprint"])
		check(b["confirmed"] == true && len(pin) == 64, 422, "confirm")
	}
	// The LAN server can be unavailable. Do not stall other console requests.
	next := func() davBinding {
		c.mu.Unlock()
		defer c.mu.Lock()
		return d.inspect(r.Context(), public, c.services.inspectionTransport(d.target, pin))
	}()
	guard()
	check(public == d.authority(), 409, "dav_certificate")
	if op == "inspect" {
		return M{"fingerprint": next.Fingerprint, "expires": next.Expires, "target": next.Target, "public": next.Public}
	}
	must(c.v.save(davFile, next))
	d.binding = next
	d.replace(&next)
	c.log.note("WebDAV", "已核对绿联证书并启用独立 HTTPS 入口。路由器规则保持原状。")
	return M{"ok": true}
}
