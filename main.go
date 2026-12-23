package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"golang.org/x/net/netutil"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

var revision = "development"

func env(k, def string) string {
	if value := os.Getenv(k); value != "" {
		return value
	}
	return def
}
func localCertificate(v vault, ip string) (tls.Certificate, string) {
	var b bundle
	if v.exists("console") {
		must(v.load("console", &b))
	}
	if b.Domain == ip {
		p, err := tls.X509KeyPair([]byte(b.Cert), []byte(b.Key))
		if err == nil && p.Leaf != nil && time.Until(p.Leaf.NotAfter) > 30*24*time.Hour && p.Leaf.VerifyHostname(ip) == nil {
			must(atomicFile(filepath.Join(v.dir, "console.crt"), []byte(b.Cert)))
			return p, fmt.Sprintf("%X", sha256.Sum256(p.Certificate[0]))
		}
	}
	key, priv, err := genKey()
	must(err)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	must(err)
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "LayoLink LAN"}, IPAddresses: []net.IP{net.ParseIP(ip)}, NotBefore: time.Now().Add(-10 * time.Minute), NotAfter: time.Now().Add(365 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	must(err)
	b = bundle{Domain: ip, Cert: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), Key: keyPEM(priv)}
	pair, err := tls.X509KeyPair([]byte(b.Cert), []byte(b.Key))
	must(err)
	must(v.save("console", b))
	must(atomicFile(filepath.Join(v.dir, "console.crt"), []byte(b.Cert)))
	return pair, fmt.Sprintf("%X", sha256.Sum256(der))
}
func probe(dir, ip, port string) bool {
	pool := x509.NewCertPool()
	pem, err := os.ReadFile(filepath.Join(dir, "console.crt"))
	if err != nil || !pool.AppendCertsFromPEM(pem) {
		return false
	}
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: ip, MinVersion: tls.VersionTLS13}}, Timeout: 4 * time.Second}
	req, err := http.NewRequest("GET", "https://127.0.0.1:"+port+"/health", nil)
	if err != nil {
		return false
	}
	req.Host = net.JoinHostPort(ip, port)
	res, err := c.Do(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	return res.StatusCode == 200
}
func tlsService(handler http.Handler, cfg *tls.Config, timeout time.Duration) *http.Server {
	return &http.Server{Handler: handler, TLSConfig: cfg, ReadHeaderTimeout: 8 * time.Second, ReadTimeout: timeout, WriteTimeout: timeout, IdleTimeout: 45 * time.Second, MaxHeaderBytes: 16384, ErrorLog: log.New(io.Discard, "", 0)}
}
func main() {
	stage := "环境配置，请检查 ADMIN_IP 是否为局域网 IPv4，端口是否正确"
	defer func() {
		if recover() != nil {
			fmt.Fprintln(os.Stderr, "启动失败 · "+stage+"。未降级为明文服务。")
			os.Exit(1)
		}
	}()
	ip := os.Getenv("ADMIN_IP")
	port := env("ADMIN_PORT", "18444")
	p, e := strconv.Atoi(port)
	require(e == nil && p > 1024 && p < 65536 && p != 8443 && lanIPv4(ip))
	data := env("DATA_DIR", "/data")
	private := filepath.Join(env("PRIVATE_DIR", "/private"), "layolink")
	if len(os.Args) > 1 {
		if os.Args[1] == "probe" && probe(private, ip, port) {
			return
		}
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	stage = "数据卷不可写或已由另一个实例占用，请使用独立命名卷并停止重复实例"
	must(os.MkdirAll(data, 0700))
	lock := lockDir(data)
	defer lock.Close()
	stage = "配置卷不可写或安全配置损坏，请检查私有命名卷，勿删除已有卷"
	v := newVault(private)
	stage = "数据卷与配置卷不配对，或此项目已有数据。请核对 go_data、go_private，迁移请使用全新项目"
	link := v.bind(data, os.Getenv("IMPORT_LEGACY") == "yes")
	stage = "旧卷读取或校验失败，请先停旧项目，确认只读挂载为原 sync_data 卷且可由 UID 1000 读取"
	imported := false
	if link.Migrated && !link.Ready {
		imported = migrate("/legacy", data)
	}
	stage = "数据库异常，请检查卷权限、空间及备份"
	s := openStore(filepath.Join(data, "sync.db"))
	defer s.Close()
	if !link.Ready {
		link.Ready = true
		must(v.save("volumes", link))
	}
	migrated := link.Migrated
	activity := &activity{}
	if imported {
		activity.note("旧卷迁移", "已核验并复制旧数据库，原卷保持只读。")
	}
	stage = "管理证书或加密配置不可用，请核对配置卷与系统时间"
	pair, fp := localCertificate(v, ip)
	certs := newCertificates(v, activity)
	if migrated {
		certs.legacyTLS = "/legacy-tls"
	}
	certs.init()
	host := net.JoinHostPort(ip, port)
	admin, code := newConsole(host, s, v, certs, migrated)
	adminSrv := tlsService(admin, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}, 10*time.Minute)
	publicSrv := tlsService(s.syncHandler(activity), &tls.Config{GetCertificate: certs.get, MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true}, 60*time.Second)
	stage = "端口监听失败，请检查管理和同步端口是否冲突"
	adminListener, err := net.Listen("tcp4", "0.0.0.0:"+port)
	must(err)
	defer adminListener.Close()
	publicListener, err := net.Listen("tcp4", "0.0.0.0:8443")
	must(err)
	defer publicListener.Close()
	fmt.Printf("LayoLink %s · 局域网管理 https://%s\n管理证书 SHA-256 %s\n", revision, host, fp)
	if code != "" {
		fmt.Printf("一次性认领码 %s · 15 分钟内有效，仅限管理员本人使用，请勿转发日志\n", code)
	}
	if imported {
		fmt.Println("只读迁移已完成，原数据库未修改。")
	}
	errs := make(chan error, 2)
	go func() { errs <- adminSrv.ServeTLS(netutil.LimitListener(adminListener, 16), "", "") }()
	go func() { errs <- publicSrv.ServeTLS(netutil.LimitListener(publicListener, 64), "", "") }()
	done := make(chan struct{})
	go func() { defer close(done); certs.run(ctx) }()
	select {
	case <-ctx.Done():
	case err := <-errs:
		if !errors.Is(err, http.ErrServerClosed) {
			must(err)
		}
	}
	stop()
	closing, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_ = publicSrv.Shutdown(closing)
	_ = adminSrv.Shutdown(closing)
	select {
	case <-done:
	case <-closing.Done():
	}
}
