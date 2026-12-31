package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
)

func (h *serviceHub) inspectTarget(ctx context.Context, r forwardSpec, public, pin string) (string, time.Time, int) {
	t := h.inspectionTransport(r.target(), pin)
	if r.Kind == "webdav" {
		b := (&davRelay{target: r.target()}).inspect(ctx, public, t)
		return b.Fingerprint, b.Expires, 401
	}
	ctx, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()
	defer t.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, "HEAD", r.Scheme+"://"+r.target()+"/", nil)
	must(err)
	req.Host = public
	req.Header.Set("X-Forwarded-Host", public)
	req.Header.Set("X-Forwarded-Proto", "https")
	resp, err := t.RoundTrip(req)
	check(!errors.Is(err, errServiceSelf), 422, "route_port", M{"reason": "self"})
	check(!errors.Is(err, errDAVPin), 502, "route_pin")
	// A plaintext HTTP status line during the handshake is definitive. Never
	// retry over HTTP or infer a protocol from a timeout or a generic TLS error.
	var header tls.RecordHeaderError
	if r.Scheme == "https" && errors.As(err, &header) && string(header.RecordHeader[:]) == "HTTP/" {
		check(false, 502, "route_offline", M{"reason": "http_response"})
	}
	check(err == nil, 502, "route_offline")
	defer resp.Body.Close()
	check(resp.StatusCode >= 200 && resp.StatusCode < 500, 502, "route_response")
	if r.Scheme == "http" {
		return "", time.Time{}, resp.StatusCode
	}
	leaf := resp.TLS.PeerCertificates[0]
	return fmt.Sprintf("%X", sha256.Sum256(leaf.Raw)), leaf.NotAfter, resp.StatusCode
}

type webRoute struct {
	spec      forwardSpec
	public    string
	ctx       context.Context
	transport *http.Transport
	proxy     *httputil.ReverseProxy
	problem   atomic.Value
	slots     chan struct{}
}

func newWebRoute(ctx context.Context, r forwardSpec, public string) *webRoute {
	a := &webRoute{ctx: ctx, spec: r, public: public, transport: davTransport(r.target(), r.Fingerprint), slots: make(chan struct{}, 16)}
	a.proxy = &httputil.ReverseProxy{
		Transport: a.transport, ErrorLog: log.New(io.Discard, "", 0),
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL.Scheme = r.Scheme
			p.Out.URL.Host = r.target()
			p.Out.Host = public
			p.Out.Trailer = nil
			h := p.Out.Header
			for key := range h {
				k := strings.ToLower(strings.ReplaceAll(key, "_", "-"))
				if strings.HasPrefix(k, "x-forwarded") || strings.HasPrefix(k, "x-layolink") || in(k, "forwarded", "x-csrf", "proxy", "x-original-url", "x-rewrite-url", "x-real-ip", "true-client-ip", "cf-connecting-ip", "x-original-host", "x-http-method-override") {
					h.Del(key)
				}
			}
			// Only forward the verified, public authority. Do not trust a client to
			// assert a private source address or request a different internal host.
			p.SetXForwarded()
			h.Set("X-Forwarded-Host", public)
			h.Set("X-Forwarded-Proto", "https")
			cookies := p.Out.Cookies()
			h.Del("Cookie")
			for _, cookie := range cookies {
				if !managementCookie(cookie.Name) {
					p.Out.AddCookie(cookie)
				}
			}
		},
		ModifyResponse: a.response,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() == nil {
				code := "route_offline"
				if errors.Is(err, errDAVPin) {
					code = "route_pin"
				}
				if errors.Is(err, errWebResponse) {
					code = "route_response"
				}
				a.problem.Store(code)
			}
			w.WriteHeader(502)
		},
	}
	return a
}

func (a *webRoute) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !in(r.Method, "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE") {
		w.WriteHeader(405)
		return
	}
	h := r.Header
	if len(h.Values("Authorization")) > 1 || len(h.Values("Origin")) > 1 || len(h.Values("Upgrade")) > 1 || len(r.Trailer) > 0 ||
		r.URL.User != nil || r.URL.Opaque != "" || !strings.HasPrefix(r.URL.Path, "/") || strings.HasPrefix(r.URL.Path, "//") ||
		strings.Contains(r.URL.Path, "\\") || strings.IndexFunc(r.URL.Path, unicode.IsControl) >= 0 ||
		(h.Get("Origin") != "" && !strings.EqualFold(h.Get("Origin"), "https://"+a.public)) ||
		(h.Get("Sec-Fetch-Site") == "cross-site" && !in(r.Method, "GET", "HEAD")) ||
		bearer.MatchString(h.Get("Authorization")) || h.Get("X-LayoLink") != "" {
		w.WriteHeader(403)
		return
	}
	upgrade := h.Get("Upgrade")
	if upgrade != "" && !(a.spec.WebSocket && strings.EqualFold(upgrade, "websocket") && r.Method == "GET" && r.ProtoMajor == 1 && h.Get("Sec-WebSocket-Key") != "") {
		w.WriteHeader(403)
		return
	}
	for _, line := range h.Values("Connection") {
		for _, key := range strings.Split(line, ",") {
			token := strings.ToLower(strings.TrimSpace(key))
			if !in(token, "keep-alive", "close") && !(token == "upgrade" && upgrade != "") {
				w.WriteHeader(403)
				return
			}
		}
	}
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	default:
		w.WriteHeader(503)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	unhook := context.AfterFunc(a.ctx, cancel)
	defer unhook()
	if a.ctx.Err() != nil {
		w.WriteHeader(503)
		return
	}
	a.proxy.ServeHTTP(w, r.WithContext(ctx))
}

var errWebResponse = errors.New("unexpected upstream response")

func (a *webRoute) response(res *http.Response) error {
	h := res.Header
	if res.StatusCode == 101 && (!a.spec.WebSocket || !strings.EqualFold(h.Get("Upgrade"), "websocket") || !strings.EqualFold(res.Request.Header.Get("Upgrade"), "websocket")) {
		return errWebResponse
	}
	// A service may not plant a session on sibling domains or redirect a user
	// to a private address, a different authority or an unencrypted origin.
	cookies := res.Cookies()
	h.Del("Set-Cookie")
	for _, c := range cookies {
		if managementCookie(c.Name) {
			continue
		}
		c.Domain = ""
		c.Secure = true
		if raw := c.String(); raw != "" {
			h.Add("Set-Cookie", raw)
		}
	}
	for _, k := range []string{"Alt-Svc", "Clear-Site-Data", "Refresh", "Access-Control-Allow-Origin", "Access-Control-Allow-Credentials", "Access-Control-Allow-Private-Network"} {
		h.Del(k)
	}
	for _, name := range []string{"Location", "Content-Location"} {
		if len(h.Values(name)) > 1 {
			return errWebResponse
		}
		if raw := h.Get(name); raw != "" {
			u, err := url.Parse(raw)
			if err != nil || u.User != nil || u.Opaque != "" || strings.Contains(u.Path, "\\") || strings.HasPrefix(u.Path, "//") || strings.IndexFunc(u.Path, unicode.IsControl) >= 0 {
				return errWebResponse
			}
			if u.Host != "" || u.Scheme != "" {
				if !(strings.EqualFold(u.Host, a.spec.target()) || strings.EqualFold(u.Host, a.public)) || !in(u.Scheme, "http", "https", "") {
					return errWebResponse
				}
				u.Scheme = "https"
				u.Host = a.public
				h.Set(name, u.String())
			}
		}
	}
	res.Trailer = nil
	if res.StatusCode >= 500 {
		a.problem.Store("route_response")
	} else {
		a.problem.Store("")
	}
	return nil
}
