package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
)

// Each approval owns its transport. Revoking or replacing it cancels active
// streams, and a new fingerprint never inherits a previously trusted socket.
type davRoute struct {
	binding   davBinding
	transport *http.Transport
	proxy     *httputil.ReverseProxy
	ctx       context.Context
	stop      context.CancelFunc
	problem   atomic.Value
	slots     chan struct{}
	mu        sync.Mutex
	failures  map[string]davFailures
}
type davFailures struct {
	count int
	until time.Time
}

func newDAVRoute(b davBinding) *davRoute {
	ctx, stop := context.WithCancel(context.Background())
	a := &davRoute{binding: b, ctx: ctx, stop: stop, transport: davTransport(b.Target, b.Fingerprint), slots: make(chan struct{}, 16), failures: make(map[string]davFailures)}
	a.proxy = &httputil.ReverseProxy{
		Transport: a.transport, ErrorLog: log.New(io.Discard, "", 0),
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL.Scheme = "https"
			p.Out.URL.Host = b.Target
			p.Out.Host = b.Target
			p.Out.Trailer = nil
			for key := range p.Out.Header {
				if !in(key, "Authorization", "Content-Type", "Content-Range", "Content-Encoding", "Content-Length", "Content-Md5", "Range", "If", "If-Match", "If-None-Match", "If-Range", "If-Modified-Since", "If-Unmodified-Since", "Dav", "Depth", "Destination", "Overwrite", "Timeout", "Lock-Token", "Translate", "Brief", "Accept", "Accept-Language", "User-Agent", "Expect", "Cache-Control", "Pragma", "X-Oc-Mtime") {
					p.Out.Header.Del(key)
				}
			}
		},
		ModifyResponse: a.response,
		ErrorHandler:   func(w http.ResponseWriter, r *http.Request, err error) { a.failed(w, r, err) },
	}
	return a
}

func (a *davRoute) failed(w http.ResponseWriter, r *http.Request, err error) {
	if r.Context().Err() == nil {
		if errors.Is(err, errDAVPin) {
			a.problem.Store("dav_pin")
		} else {
			a.problem.Store("dav_offline")
		}
	}
	w.WriteHeader(http.StatusBadGateway)
}

// Bound repeated failed logins without keeping any WebDAV credentials.
func (a *davRoute) throttle(ip string, failed bool) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	if len(a.failures) >= 512 {
		for k, f := range a.failures {
			if now.After(f.until) {
				delete(a.failures, k)
			}
		}
	}
	f, known := a.failures[ip]
	if !known && len(a.failures) >= 512 {
		return true
	}
	if now.After(f.until) {
		f = davFailures{until: now.Add(time.Minute)}
	}
	if failed {
		f.count++
		a.failures[ip] = f
	}
	return f.count >= 8
}

// WebDAV paths are passed unchanged, including escaped Unicode, spaces,
// literal percent signs and trailing slashes. Do not normalize traversal.
func davPath(u *url.URL) bool {
	if u.User != nil || u.Fragment != "" || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || !strings.HasPrefix(u.Path, "/") || strings.Contains(u.Path, "//") || strings.Contains(u.Path, "\\") || strings.IndexFunc(u.Path, unicode.IsControl) >= 0 {
		return false
	}
	escaped := strings.ToLower(u.EscapedPath())
	if strings.Contains(escaped, "%2f") || strings.Contains(escaped, "%5c") {
		return false
	}
	for _, part := range strings.Split(u.Path, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	return true
}

// Destination, tagged If headers and redirect destinations must refer to
// this exact HTTPS origin. A path-only reference is also safe on this origin.
func davURL(raw, from, to string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || !davPath(u) {
		return "", false
	}
	if u.Host == "" && u.Scheme == "" {
		return u.EscapedPath(), true
	}
	if u.Scheme != "https" || !strings.EqualFold(u.Host, from) {
		return "", false
	}
	return "https://" + to + u.EscapedPath(), true
}

var davTag = regexp.MustCompile("<([^<>]+)>")
var davLockID = regexp.MustCompile("^[0-9]+$")

func (a *davRoute) prepare(r *http.Request) bool {
	h := r.Header
	if len(h.Values("Destination")) > 1 || len(h.Values("If")) > 1 || len(h.Values("Authorization")) > 1 || h.Get("Upgrade") != "" || len(r.Trailer) > 0 || len(h.Values("Trailer")) > 0 {
		return false
	}
	// ReverseProxy removes Connection-nominated headers before Rewrite.
	// Refuse nominations of credentials, locks, preconditions or destinations.
	for _, value := range h.Values("Connection") {
		for _, key := range strings.Split(value, ",") {
			if !in(strings.ToLower(strings.TrimSpace(key)), "close", "keep-alive") {
				return false
			}
		}
	}
	b := a.binding
	if raw := h.Get("Destination"); raw != "" || in(r.Method, "COPY", "MOVE") {
		dest, ok := davURL(raw, b.Public, b.Target)
		if !ok {
			return false
		}
		h.Set("Destination", dest)
	}
	if tags := h.Get("If"); tags != "" {
		valid := true
		out := davTag.ReplaceAllStringFunc(tags, func(s string) string {
			token := s[1 : len(s)-1]
			if strings.HasPrefix(token, "opaquelocktoken:") || strings.HasPrefix(token, "urn:") || davLockID.MatchString(token) {
				return s
			}
			u, ok := davURL(token, b.Public, b.Target)
			if !ok {
				valid = false
			}
			return "<" + u + ">"
		})
		if !valid {
			return false
		}
		h.Set("If", out)
	}
	return true
}

const davSandbox = "default-src 'none'; frame-ancestors 'none'; sandbox"

// A sandbox with an opaque origin makes even an index's own links cross-site.
// Preserve the origin only for HTML collection listings. Scripts, forms and
// framing stay disabled, and files keep the opaque origin.
type davIndexWriter struct{ http.ResponseWriter }

func (w davIndexWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w davIndexWriter) WriteHeader(status int) {
	h := w.Header()
	if status == http.StatusOK && len(h.Values("Content-Type")) == 1 && len(h.Values("Content-Disposition")) == 0 && len(h.Values("Content-Range")) == 0 {
		if media, _, err := mime.ParseMediaType(h.Get("Content-Type")); err == nil && media == "text/html" {
			h.Set("Content-Security-Policy", davSandbox+" allow-same-origin; base-uri 'none'")
		}
	}
	w.ResponseWriter.WriteHeader(status)
}

func (d *davRelay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "private, no-store")
	h.Set("Content-Security-Policy", davSandbox)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	a := d.route.Load()
	cert := d.certs.active.Load()
	if a == nil || r.TLS == nil || !cert.valid() || !strings.EqualFold(r.Host, a.binding.Public) ||
		!strings.EqualFold(r.TLS.ServerName, cert.domain) || !strings.EqualFold(r.Host, cert.domain+":"+d.port) || !time.Now().Before(a.binding.Expires) {
		w.WriteHeader(http.StatusMisdirectedRequest)
		return
	}
	if !in(r.Method, "GET", "HEAD", "PUT", "DELETE", "OPTIONS", "PROPFIND", "PROPPATCH", "MKCOL", "MOVE", "COPY", "LOCK", "UNLOCK") {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.URL.IsAbs() || r.URL.Host != "" || !davPath(r.URL) || !a.prepare(r) || (r.Header.Get("Origin") != "" && !strings.EqualFold(r.Header.Get("Origin"), "https://"+a.binding.Public)) || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if a.throttle(source(r), false) {
		h.Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	unlink := context.AfterFunc(a.ctx, cancel)
	defer unlink()
	if a.ctx.Err() != nil || a != d.route.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	r = r.WithContext(ctx)
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	_, _, basicOK := r.BasicAuth()
	if !(strings.EqualFold(scheme, "basic") && basicOK || strings.EqualFold(scheme, "digest") && token != "") {
		r.Header.Del("Authorization")
		if r.Method != "OPTIONS" {
			// Return the NAS's real Basic/Digest challenge, without forwarding
			// an anonymous body, file path or mutating request.
			a.challenge(w, r)
			return
		}
	}
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/") {
		w = davIndexWriter{w}
	}
	a.proxy.ServeHTTP(w, r)
}

func (a *davRoute) challenge(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "PROPFIND", "https://"+a.binding.Target+"/", nil)
	req.Header.Set("Depth", "0")
	resp, err := a.transport.RoundTrip(req)
	if err != nil {
		a.failed(w, r, err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 401 || !davChallenge(resp.Header) {
		a.problem.Store("dav_login")
		w.WriteHeader(502)
		return
	}
	for _, v := range resp.Header.Values("WWW-Authenticate") {
		w.Header().Add("WWW-Authenticate", v)
	}
	w.WriteHeader(401)
}

func (a *davRoute) response(res *http.Response) error {
	h := res.Header
	if res.StatusCode == 101 {
		return errors.New("upgrade forbidden")
	}
	for k := range h {
		if !in(k, "Content-Type", "Content-Length", "Content-Range", "Content-Encoding", "Content-Disposition", "Content-Location", "Location", "Etag", "Last-Modified", "Date", "Accept-Ranges", "Allow", "Dav", "Lock-Token", "Timeout", "Www-Authenticate", "Authentication-Info", "Ms-Author-Via", "Retry-After", "X-Oc-Mtime") {
			h.Del(k)
		}
	}
	res.Trailer = nil
	if res.StatusCode == 401 && res.Request.Header.Get("Authorization") != "" {
		a.throttle(source(res.Request), true)
	}
	b := a.binding
	for _, name := range []string{"Location", "Content-Location"} {
		if raw := h.Get(name); raw != "" {
			redirect, ok := davURL(raw, b.Target, b.Public)
			if !ok {
				return errors.New("unexpected WebDAV redirect")
			}
			h.Set(name, redirect)
		}
	}
	if res.StatusCode == 207 || (res.Request != nil && res.Request.Method == "LOCK" && res.StatusCode >= 200 && res.StatusCode < 300) {
		if enc := h.Get("Content-Encoding"); enc != "" && enc != "identity" {
			return errors.New("encoded multistatus")
		}
		// Rewrite absolute DAV hrefs in metadata only. Never inspect file bytes.
		res.Body = &davMetadata{ReadCloser: res.Body, old: []byte("https://" + b.Target + "/"), new: []byte("https://" + b.Public + "/")}
		res.ContentLength = -1
		h.Del("Content-Length")
	}
	a.problem.Store("")
	return nil
}

// Streaming replacement keeps a bounded look-behind across network reads,
// even for very large PROPFIND results or a prefix split over multiple reads.
type davMetadata struct {
	io.ReadCloser
	old, new, tail, out []byte
	err                 error
}

func (m *davMetadata) Read(p []byte) (int, error) {
	for len(m.out) == 0 && m.err == nil {
		buf := make([]byte, len(m.tail)+32*1024)
		n, err := m.ReadCloser.Read(buf[copy(buf, m.tail):])
		buf = buf[:len(m.tail)+n]
		m.err = err
		i := len(buf)
		if err == nil {
			for k := min(len(m.old)-1, i); k > 0; k-- {
				if bytes.Equal(buf[i-k:], m.old[:k]) {
					i -= k
					break
				}
			}
		}
		m.tail = buf[i:]
		m.out = bytes.ReplaceAll(buf[:i], m.old, m.new)
	}
	n := copy(p, m.out)
	m.out = m.out[n:]
	if len(m.out) == 0 {
		return n, m.err
	}
	return n, nil
}
