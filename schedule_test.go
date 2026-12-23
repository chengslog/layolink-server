package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestScheduledSigningAndRecovery(t *testing.T) {
	v := newVault(filepath.Join(t.TempDir(), "vault"))
	log := &activity{}
	c, f := simulated(t, v, log)
	c.init()
	f.mode("add", false)
	c.configure(M{"domain": fakeDomain, "zone": fakeZone, "access": fakeConfig.ID, "secret": fakeConfig.Secret, "wait": float64(180), "accepted": true})
	await := func(op *certificates, stage string) {
		t.Helper()
		until := time.Now().Add(15 * time.Second)
		for time.Now().Before(until) {
			s := op.status()
			if s["busy"] == false && s["stage"] == stage {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("timeout waiting for %s, stage %s", stage, op.status()["stage"])
	}
	start := func(op *certificates) func() {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); op.run(ctx) }()
		return func() { cancel(); <-done }
	}
	stop := start(c)
	await(c, "添加 TXT失败")
	stop()
	f.assert(t, 1, 0, 0)
	var plan renewal
	must(v.load("schedule", &plan))
	if plan.Delay != 15*time.Minute || time.Until(plan.Next) < 14*time.Minute {
		t.Fatal("first backoff missing")
	}
	restart := func() *certificates {
		op := newCertificates(v, log)
		op.directory = c.directory
		op.roots = f.roots()
		op.dnsTransport = f
		op.pause = c.pause
		op.init()
		return op
	}
	retry := restart()
	if retry.plan.Delay != 15*time.Minute || !retry.plan.Next.Equal(plan.Next) {
		t.Fatal("did not retain next attempt on restart")
	}
	stop = start(retry)
	time.Sleep(180 * time.Millisecond)
	f.assert(t, 1, 0, 0)
	retry.retry()
	await(retry, "添加 TXT失败")
	stop()
	must(v.load("schedule", &plan))
	if plan.Delay != 30*time.Minute {
		t.Fatal("second backoff missing")
	}
	plan.Next = time.Now().Add(100 * time.Millisecond)
	must(v.save("schedule", plan))
	f.mode("", true)
	short := restart()
	stop = start(short)
	await(short, "证书已加载")
	stop()
	first := short.active.Load()
	if !first.due(fakeDomain) {
		t.Fatal("test certificate was not due")
	}
	f.assert(t, 3, 1, 1)
	must(v.load("schedule", &plan))
	if plan.Delay != 0 || time.Until(plan.Next) < 11*time.Hour {
		t.Fatal("did not return to periodic checking")
	}
	plan.Next = time.Now().Add(100 * time.Millisecond)
	must(v.save("schedule", plan))
	f.mode("", false)
	fresh := restart()
	stop = start(fresh)
	await(fresh, "证书已加载")
	stop()
	if fresh.active.Load().due(fakeDomain) || fresh.active.Load().pair.Leaf.SerialNumber.Cmp(first.pair.Leaf.SerialNumber) == 0 {
		t.Fatal("timer failed to rotate")
	}
	f.assert(t, 4, 2, 2)
}
func TestPreviousBundleAndIPv6Loopback(t *testing.T) {
	v := newVault(filepath.Join(t.TempDir(), "vault"))
	log := &activity{}
	c, f := simulated(t, v, log)
	c.legacyTLS = t.TempDir()
	key, der, err := genKey()
	must(err)
	leaf := f.sign([]string{fakeDomain}, key.Public(), false)
	raw, err := json.Marshal(M{"key": keyPEM(der), "cert": string(leaf)})
	must(err)
	must(os.WriteFile(filepath.Join(c.legacyTLS, "bundle.json"), raw, 0600))
	if !c.check(t.Context(), fakeConfig) {
		t.Fatal("valid old bundle could not be imported")
	}
	f.assert(t, 0, 0, 0)
	if _, err := c.get(&tls.ClientHelloInfo{ServerName: "other.example.test"}); err == nil {
		t.Fatal("served wrong name")
	}
	l, err := net.Listen("tcp6", "[::1]:0")
	must(err)
	server := tlsService(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { send(w, 200, "ok") }), &tls.Config{GetCertificate: c.get, MinVersion: tls.VersionTLS12}, time.Second)
	go server.ServeTLS(l, "", "")
	defer server.Close()
	con, err := tls.Dial("tcp6", l.Addr().String(), &tls.Config{ServerName: fakeDomain, RootCAs: f.roots()})
	must(err)
	defer con.Close()
	if con.ConnectionState().PeerCertificates[0].SerialNumber.Cmp(c.active.Load().pair.Leaf.SerialNumber) != 0 {
		t.Fatal("different imported certificate")
	}
}
