package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const fakeDomain = "sync.example.test"
const fakeZone = "example.test"

var fakeConfig = dnsSettings{Domain: fakeDomain, Zone: fakeZone, ID: "fake-id-12345", Secret: "dummy-password-3456", Wait: 180, Accepted: true}

// Implements only the RFC 8555 endpoints exercised by this service, plus the
// signed AliDNS SDK requests. All records, the private CA and account are ephemeral.
type fixtureCA struct {
	domain                                  string
	aliases                                 map[string]string
	aliasAdds                               int
	mu                                      sync.Mutex
	root                                    *x509.Certificate
	signer                                  *ecdsa.PrivateKey
	base, account, token, txt, record, leaf string
	valid                                   bool
	orders, adds, deletes                   int
	failure                                 string
	short                                   bool
	unexpected                              string
}

func testCA() *fixtureCA {
	key, _, err := genKey()
	must(err)
	template := &x509.Certificate{IsCA: true, BasicConstraintsValid: true, Subject: pkix.Name{CommonName: "LayoLink isolated test CA"}, SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-180 * 24 * time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour), KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	must(err)
	root, err := x509.ParseCertificate(der)
	must(err)
	return &fixtureCA{root: root, signer: key, domain: fakeDomain}
}
func (f *fixtureCA) roots() *x509.CertPool { p := x509.NewCertPool(); p.AddCert(f.root); return p }
func (f *fixtureCA) sign(names []string, pub any, short bool) []byte {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	must(err)
	before := time.Now().Add(-time.Hour)
	after := before.Add(90 * 24 * time.Hour)
	if short {
		before = before.Add(-75 * 24 * time.Hour)
		after = before.Add(90 * 24 * time.Hour)
	}
	template := &x509.Certificate{SerialNumber: serial, DNSNames: names, NotBefore: before, NotAfter: after, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, f.root, pub, f.signer)
	must(err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
func (f *fixtureCA) Call(r *http.Request, _ *http.Transport) (*http.Response, error) {
	if r.URL.Scheme != "https" || r.URL.Host != "alidns.aliyuncs.com" {
		f.mu.Lock()
		f.unexpected = "wrong SDK scheme or host: " + r.URL.Scheme + " " + r.URL.Host
		f.mu.Unlock()
		return nil, errors.New("unexpected endpoint")
	}
	// Generated SDK headers can have lower-case keys. A server receives
	// canonicalized names after net/http writes the request.
	headers := make(http.Header)
	for key, vals := range r.Header {
		headers[http.CanonicalHeaderKey(key)] = vals
	}
	r.Header = headers
	w := httptest.NewRecorder()
	f.ServeHTTP(w, r)
	return w.Result(), nil
}
func (f *fixtureCA) handleDNS(w http.ResponseWriter, r *http.Request) {
	if r.Body == nil {
		r.Body = http.NoBody
	}
	must(r.ParseForm())
	a := r.Header.Get("x-acs-action")
	if a == "" {
		a = r.Form.Get("Action")
	}
	if r.Method != "POST" || r.Header.Get("Authorization") == "" && r.Form.Get("Signature") == "" {
		f.reject(w, "unsigned")
		return
	}
	switch a {
	case "DescribeDomainRecords":
		label := r.Form.Get("KeyWord")
		if f.aliases == nil || !dnsLabel.MatchString(label) || r.Form.Get("DomainName") != fakeZone || r.Form.Get("SearchMode") != "EXACT" {
			f.reject(w, "unexpected DNS read")
			return
		}
		if f.failure == "lookup" {
			send(w, 403, M{"Code": "Forbidden.RAM", "Message": "DO-NOT-ECHO " + fakeConfig.Secret, "RequestId": "unit"})
			return
		}
		records := A{}
		if host, ok := f.aliases[label]; ok {
			records = append(records, M{"DomainName": fakeZone, "RR": label, "Type": "CNAME", "Line": "default", "Value": host, "Status": "ENABLE", "RecordId": "56789001234567"})
		}
		send(w, 200, M{"TotalCount": len(records), "DomainRecords": M{"Record": records}, "RequestId": "unit"})
	case "AddDomainRecord":
		if r.Form.Get("Type") == "CNAME" {
			label := r.Form.Get("RR")
			if f.aliases == nil || !dnsLabel.MatchString(label) || f.aliases[label] != "" || r.Form.Get("DomainName") != fakeZone || r.Form.Get("Value") != fakeDomain || r.Form.Get("TTL") != "600" {
				f.reject(w, "unexpected alias or already exists")
				return
			}
			if f.failure == "alias-denied" {
				send(w, 403, M{"Code": "Forbidden.RAM", "Message": "DO-NOT-ECHO " + fakeConfig.Secret, "RequestId": "unit"})
				return
			}
			f.aliases[label] = fakeDomain
			f.aliasAdds++
			send(w, 200, M{"RecordId": "56789001234567", "RequestId": "unit"})
			return
		}
		if r.Form.Get("DomainName") != fakeZone || r.Form.Get("RR") != "_acme-challenge."+strings.TrimSuffix(f.domain, "."+fakeZone) || r.Form.Get("Type") != "TXT" || r.Form.Get("TTL") != "600" || f.txt != "" {
			f.reject(w, "DNS action or parameters")
			return
		}
		if f.failure == "add" {
			send(w, 403, M{"Code": "Forbidden.RAM", "Message": "DO-NOT-ECHO " + fakeConfig.Secret, "RequestId": "unit"})
			return
		}
		f.adds++
		f.record = fmt.Sprintf("9876543210123456%d", f.adds)
		f.txt = r.Form.Get("Value")
		send(w, 200, M{"RecordId": f.record, "RequestId": "unit"})
	case "DeleteDomainRecord":
		if f.txt == "" || f.record != r.Form.Get("RecordId") {
			f.reject(w, "deleted a different record")
			return
		}
		if f.failure == "delete" {
			send(w, 403, M{"Code": "Forbidden.RAM", "Message": "DO-NOT-ECHO", "RequestId": "unit"})
			return
		}
		f.deletes++
		f.txt = ""
		send(w, 200, M{"RecordId": f.record, "RequestId": "unit"})
	default:
		f.reject(w, "unsupported DNS request")
	}
}
func (f *fixtureCA) reject(w http.ResponseWriter, why string) {
	f.unexpected = why
	send(w, 400, M{"type": "urn:ietf:params:acme:error:malformed", "detail": "bad fixture request"})
}
func un64(s string) []byte { b, err := base64.RawURLEncoding.DecodeString(s); must(err); return b }
func sha64(s string) string {
	sum := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
func (f *fixtureCA) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path == "/" || r.URL.Path == "" {
		f.handleDNS(w, r)
		return
	}
	base := f.base
	w.Header().Set("Replay-Nonce", secret(16))
	if r.Method == "HEAD" {
		w.WriteHeader(200)
		return
	}
	if r.URL.Path == "/directory" {
		send(w, 200, M{"newNonce": base + "/nonce", "newAccount": base + "/account", "newOrder": base + "/new", "meta": M{"termsOfService": base + "/terms"}})
		return
	}
	var jws map[string]string
	must(json.NewDecoder(r.Body).Decode(&jws))
	protected := parse(string(un64(jws["protected"])))
	if protected["url"] != base+r.URL.Path || protected["alg"] != "ES256" || jws["signature"] == "" {
		f.reject(w, "bad ACME envelope")
		return
	}
	payload := parse(string(un64(jws["payload"])))
	if r.URL.Path == "/new" && f.aliases != nil {
		if ids, ok := payload["identifiers"].(A); ok && len(ids) == 1 {
			if item, ok := ids[0].(M); ok {
				name := str(item["value"])
				if name == fakeDomain || (strings.HasSuffix(name, "."+fakeZone) && f.aliases[strings.TrimSuffix(name, "."+fakeZone)] == fakeDomain) {
					f.domain = name
				}
			}
		}
	}
	ident := M{"type": "dns", "value": f.domain}
	order := M{"status": "pending", "identifiers": A{ident}, "authorizations": A{base + "/auth"}, "finalize": base + "/final"}
	auth := M{"identifier": ident, "status": "pending"}
	ch := M{"type": "dns-01", "url": base + "/answer", "status": "pending", "token": f.token}
	if f.valid {
		ch["status"] = "valid"
		auth["status"] = "valid"
		order["status"] = "ready"
	}
	if f.leaf != "" {
		order["status"] = "valid"
		order["certificate"] = base + "/pem"
	}
	auth["challenges"] = A{ch}
	switch r.URL.Path {
	case "/account":
		if payload["termsOfServiceAgreed"] != true {
			f.reject(w, "missing terms")
			return
		}
		code := 201
		jwk := encode(protected["jwk"])
		if f.account != "" {
			if f.account != jwk {
				f.reject(w, "account key changed")
				return
			}
			code = 200
		}
		f.account = jwk
		w.Header().Set("Location", base+"/account/1")
		send(w, code, M{"status": "valid"})
	case "/new":
		if encode(payload["identifiers"]) != encode(A{ident}) || protected["kid"] != base+"/account/1" {
			f.reject(w, "bad order")
			return
		}
		f.orders++
		f.token = secret(16)
		f.valid = false
		f.leaf = ""
		order["status"] = "pending"
		delete(order, "certificate")
		w.Header().Set("Location", base+"/order")
		send(w, 201, order)
	case "/auth":
		send(w, 200, auth)
	case "/answer":
		if f.txt != sha64(f.token+"."+sha64(f.account)) {
			f.reject(w, "wrong challenge record")
			return
		}
		if f.failure == "answer" {
			send(w, 400, M{"type": "urn:ietf:params:acme:error:dns", "detail": "DO-NOT-ECHO"})
			return
		}
		f.valid = true
		send(w, 200, ch)
	case "/order":
		send(w, 200, order)
	case "/final":
		csr, err := x509.ParseCertificateRequest(un64(str(payload["csr"])))
		if err != nil || csr.CheckSignature() != nil || !f.valid || len(csr.DNSNames) != 1 || csr.DNSNames[0] != f.domain {
			f.reject(w, "CSR not authorized")
			return
		}
		names := csr.DNSNames
		if f.failure == "wrong-name" {
			names = []string{"other.example.test"}
		}
		f.leaf = string(f.sign(names, csr.PublicKey, f.short))
		order["status"] = "valid"
		order["certificate"] = base + "/pem"
		w.Header().Set("Location", base+"/order")
		send(w, 200, order)
	case "/pem":
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write([]byte(f.leaf))
	default:
		f.reject(w, "unsupported ACME operation")
	}
}
func (f *fixtureCA) mode(failure string, short bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failure = failure
	f.short = short
}
func (f *fixtureCA) assert(t *testing.T, orders, adds, deletes int) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.unexpected != "" || f.orders != orders || f.adds != adds || f.deletes != deletes {
		t.Fatalf("mock calls: orders=%d, adds=%d, deletes=%d, unexpected=%s", f.orders, f.adds, f.deletes, f.unexpected)
	}
}
func simulated(t *testing.T, v vault, a *activity) (*certificates, *fixtureCA) {
	f := testCA()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	f.mu.Lock()
	f.base = srv.URL
	f.mu.Unlock()
	c := newCertificates(v, a)
	c.directory = f.base + "/directory"
	c.roots = f.roots()
	c.dnsTransport = f
	c.pause = func(ctx context.Context, d time.Duration) error {
		if d != 180*time.Second {
			return errors.New("bad propagation delay")
		}
		return nil
	}
	return c, f
}
func TestCertificateCycle(t *testing.T) {
	v := newVault(filepath.Join(t.TempDir(), "private"))
	log := &activity{}
	c, f := simulated(t, v, log)
	c.init()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	no := fakeConfig
	no.Accepted = false
	if c.check(ctx, no) {
		t.Fatal("issued without consent")
	}
	f.assert(t, 0, 0, 0)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	srv := tlsService(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { send(w, 200, "ok") }), &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: c.get}, time.Second)
	go srv.ServeTLS(l, "", "")
	defer srv.Close()
	connect := func() string {
		conn, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{ServerName: fakeDomain, RootCAs: f.roots()})
		if err != nil {
			return ""
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0].SerialNumber.String()
	}
	if connect() != "" {
		t.Fatal("unexpected certificate before enrollment")
	}
	f.mode("", true)
	if !c.cycle(ctx, fakeConfig) {
		t.Log(c.status())
		f.assert(t, 1, 1, 1)
		t.Fatal(c.status())
	}
	first := connect()
	if first == "" {
		t.Fatal("first TLS handshake failed")
	}
	f.assert(t, 1, 1, 1)
	raw, err := os.ReadFile(filepath.Join(v.dir, "current"))
	must(err)
	if strings.Contains(string(raw), "PRIVATE KEY") {
		t.Fatal("stored unencrypted private key")
	}
	for _, kind := range []string{"add", "answer", "wrong-name"} {
		f.mode(kind, false)
		if c.check(ctx, fakeConfig) || connect() != first {
			t.Fatalf("old certificate not preserved for %s", kind)
		}
		if kind == "add" && !strings.Contains(str(c.status()["hint"]), "AddDomainRecord") {
			t.Fatal("RAM denial must be distinguished from a generic network failure")
		}
		after, err := os.ReadFile(filepath.Join(v.dir, "current"))
		must(err)
		if string(raw) != string(after) {
			t.Fatal("old persisted bundle overwritten")
		}
	}
	f.assert(t, 4, 3, 3)
	f.mode("delete", false)
	if c.check(ctx, fakeConfig) {
		t.Fatal("delete failure not recorded")
	}
	second := connect()
	if second == "" || second == first {
		t.Fatal("no live rotation")
	}
	f.assert(t, 5, 4, 3)
	f.mode("", false)
	if !c.check(ctx, fakeConfig) {
		t.Fatal("cleanup retry failed")
	}
	f.assert(t, 5, 4, 4)
	restart := newCertificates(v, log)
	restart.roots = f.roots()
	restart.init()
	if restart.active.Load().pair.Leaf.SerialNumber.String() != second {
		t.Fatal("not restored")
	}
	must(atomicFile(filepath.Join(v.dir, "current"), []byte("invalid")))
	fallback := newCertificates(v, log)
	fallback.roots = f.roots()
	fallback.init()
	if fallback.active.Load().pair.Leaf.SerialNumber.String() != first {
		t.Fatal("no previous fallback")
	}
	for _, s := range []string{"DO-NOT-ECHO", fakeConfig.Secret, fakeConfig.ID, "PRIVATE KEY"} {
		if strings.Contains(encode(log.events), s) {
			t.Fatal("sensitive log")
		}
	}
}
