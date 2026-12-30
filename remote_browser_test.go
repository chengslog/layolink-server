package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Started only by ci/remote_browser.py. The temporary control channel is not
// linked into the image. Neither a command nor a test URL can select a real
// host, resolver, DNS provider, issuer or existing data directory.
func TestRemoteBrowserHost(t *testing.T) {
	dir := os.Getenv("LAYOLINK_REMOTE_BROWSER_TEST")
	if dir == "" {
		t.Skip("started by ci/remote_browser.py")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("fresh fixture directory required")
	}
	c, f, api, password := remoteDemo(t)
	api("register", M{"id": "离线测试手机", "role": "editor"}, "")
	api("register", M{"id": "测试桌面", "role": "writer"}, "")
	api("services", approveRule(api("services", draftRule("photos"), "")), "")
	localKey, _ := localCertificate(c.v, c.ports.nas)
	asPEM := func(der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	deadline := time.Now().Add(7 * time.Minute)
	publicAddress := "127.0.0.1:0"
	for n := 0; n < 4; n++ {
		if n > 0 {
			// Reopen all encrypted account, certificate and route journals.
			// No session, pairing state or signing challenge is copied.
			certs := newCertificates(c.v, c.log)
			certs.directory, certs.roots, certs.dnsTransport, certs.pause = c.certs.directory, f.roots(), f, c.certs.pause
			certs.init()
			c, _ = newConsole(c.host, c.s, c.v, certs, false)
		}
		stop := serveServiceHub(t, c)
		lan, err := net.Listen("tcp4", "127.0.0.1:0")
		must(err)
		public, err := net.Listen("tcp4", publicAddress)
		must(err)
		publicAddress = public.Addr().String()
		srv := tlsService(c, &tls.Config{Certificates: []tls.Certificate{localKey}, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true}, time.Minute)
		edge := tlsService(c.services.handler(c.withApps(c.s.syncHandler(c.log))), &tls.Config{GetCertificate: c.services.get, MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true}, time.Minute)
		go srv.ServeTLS(lan, "", "")
		go edge.ServeTLS(public, "", "")
		fixture, err := json.Marshal(M{
			"lan": c.host, "remote": remoteTestHost, "password": password,
			"ips":   M{c.host: lan.Addr().String(), remoteTestHost: public.Addr().String()},
			"roots": M{c.host: asPEM(localKey.Certificate[0]), remoteTestHost: asPEM(f.root.Raw)},
		})
		must(err)
		must(atomicFile(filepath.Join(dir, fmt.Sprintf("fixture-%d.json", n)), fixture))
		done := false
		for time.Now().Before(deadline) {
			if _, err = os.Stat(filepath.Join(dir, "stop")); err == nil {
				done = true
				break
			}
			if _, err = os.Stat(filepath.Join(dir, fmt.Sprintf("restart-%d", n))); err == nil {
				break
			}
			time.Sleep(70 * time.Millisecond)
		}
		stop()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		must(srv.Shutdown(ctx))
		must(edge.Shutdown(ctx))
		cancel()
		c.services.close()
		if done {
			if f.unexpected != "" {
				t.Fatal("unexpected DNS or ACME operation")
			}
			return
		}
		if !time.Now().Before(deadline) {
			t.Fatal("remote browser fixture timeout")
		}
	}
	t.Fatal("restart limit")
}
