package main

import (
	"crypto/tls"
	"encoding/pem"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Runs on the GitHub runner's isolated bridge only. The container has no
// external route. Its hosts file points both fixed service names here.
func TestIsolatedEdge(t *testing.T) { isolatedEdge(t, 3, 2, 2) }

// Each managed deployment has its own synthetic account and one successful
// issuance. Reusing state across deployments would mix independent accounts.
func TestManagedEdge(t *testing.T) { isolatedEdge(t, 1, 1, 1) }

// The route fixture shares one ACME account across synthetic names.
func TestForwardEdge(t *testing.T) {
	switch os.Getenv("LAYOLINK_ROUTE_TEST") {
	case "baseline":
		isolatedEdge(t, 2, 2, 2)
	case "upgrade":
		isolatedEdge(t, 4, 4, 4)
	default:
		t.Skip("started by ci/managed_routes.py")
	}
}
func isolatedEdge(t *testing.T, orders, adds, deletes int) {
	dir := os.Getenv("LAYOLINK_EDGE_DIR")
	if dir == "" {
		t.Skip("started by ci/container.py")
	}
	ip := net.ParseIP(os.Getenv("LAYOLINK_EDGE_IP"))
	if !ip.IsPrivate() || ip.To4() == nil {
		t.Fatal("private Docker bridge address required")
	}
	f := testCA()
	if t.Name() == "TestForwardEdge" {
		f.aliases = map[string]string{}
	}
	f.base = "https://acme-v02.api.letsencrypt.org"
	key, private, err := genKey()
	must(err)
	leaf := f.sign([]string{"acme-v02.api.letsencrypt.org", "alidns.aliyuncs.com"}, &key.PublicKey, false)
	pair, err := tls.X509KeyPair(leaf, []byte(keyPEM(private)))
	must(err)
	l, err := net.Listen("tcp4", net.JoinHostPort(ip.String(), "443"))
	must(err)
	server := tlsService(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mode, err := os.ReadFile(filepath.Join(dir, "mode"))
		if err != nil {
			http.Error(w, "fixture state missing", 400)
			return
		}
		flag := strings.TrimSpace(string(mode))
		f.mode(flag, flag == "short")
		switch r.Host {
		case "alidns.aliyuncs.com":
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
		case "acme-v02.api.letsencrypt.org":
			if r.URL.Path == "/" {
				http.NotFound(w, r)
				return
			}
		default:
			http.NotFound(w, r)
			return
		}
		f.ServeHTTP(w, r)
	}), &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}, 10*time.Second)
	go server.ServeTLS(l, "", "")
	defer server.Close()
	dav, err := net.Listen("tcp4", net.JoinHostPort(ip.String(), "5006"))
	must(err)
	web := tlsService(fixtureWebDAV(), &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}, 12*time.Second)
	go web.ServeTLS(dav, "", "")
	defer web.Close()
	must(atomicFile(filepath.Join(dir, "root.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.root.Raw})))
	for end := time.Now().Add(8 * time.Minute); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(dir, "stop")); err == nil {
			f.assert(t, orders, adds, deletes)
			if t.Name() == "TestForwardEdge" {
				f.mu.Lock()
				defer f.mu.Unlock()
				if f.txt != "" || f.aliasAdds != map[string]int{"baseline": 1, "upgrade": 2}[os.Getenv("LAYOLINK_ROUTE_TEST")] {
					t.Fatal("unexpected route DNS activity")
				}
			}
			return
		}
	}
	t.Fatal("isolated bridge fixture timeout")
}
