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
	"sync/atomic"
	"syscall"
	"time"
)

var revision = "development"
var releaseVersion = "development"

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

// The LAN certificate is self-signed and intentionally never shared with the
// sync service. Long-running NAS installations also need to rotate this key.
type managementTLS struct {
	current atomic.Pointer[tls.Certificate]
}

func (m *managementTLS) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return m.current.Load(), nil
}
func (m *managementTLS) refresh(v vault, ip string, events *activity) {
	if time.Until(m.current.Load().Leaf.NotAfter) > 30*24*time.Hour {
		return
	}
	defer func() {
		if recover() != nil {
			events.note("管理证书更新失败", "请核对系统时间与配置卷，继续使用当前管理证书。")
			fmt.Println("管理证书更新失败，请核对系统时间与配置卷。")
		}
	}()
	pair, fp := localCertificate(v, ip)
	m.current.Store(&pair)
	events.note("管理证书更新", "管理端已更换自签证书。请在绿联 Docker 日志中核对最新指纹。")
	fmt.Printf("管理证书已更新 · 管理证书 SHA-256 %s\n", fp)
}
func (m *managementTLS) run(ctx context.Context, v vault, ip string, events *activity) {
	ticker := time.NewTicker(12 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.refresh(v, ip, events)
		}
	}
}

// Filled only by the verified managed probe. Never fallback to a path
// lookup after checking a managed public certificate by descriptor.
var probeCertificate []byte

func probe(dir, ip, port string) bool {
	pool := x509.NewCertPool()
	pem := probeCertificate
	if pem == nil {
		var err error
		pem, err = os.ReadFile(filepath.Join(dir, "console.crt"))
		if err != nil {
			return false
		}
	}
	if !pool.AppendCertsFromPEM(pem) {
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

// Set only during synchronous startup. Codes are constants, never OS errors
// or paths. The default, named-volume layout has no subdirectory.
var storageCode, storageSub string
var newIsolated bool

func main() {
	if len(os.Args) > 1 && directoryCommand(os.Args[1:]) {
		return
	}
	stage := "启动身份或目录初始化失败，请核对启动权限及原配对目录 data、private，勿删除数据"
	defer func() {
		if recover() != nil {
			if storageCode != "" {
				fmt.Fprintln(os.Stderr, "STORAGE", storageCode)
			}
			fmt.Fprintln(os.Stderr, "启动失败 · "+stage+"。未降级为明文服务。")
			os.Exit(1)
		}
	}()
	serviceEntry()
	storageCode = ""
	stage = "环境配置，请检查 ADMIN_IP 是否为局域网 IPv4，端口是否正确"
	ip := os.Getenv("ADMIN_IP")
	port := env("ADMIN_PORT", "18444")
	p, e := strconv.Atoi(port)
	require(e == nil && p > 1024 && p < 65536 && p != 8443 && lanIPv4(ip))
	data := env("DATA_DIR", "/data")
	private := filepath.Join(env("PRIVATE_DIR", "/private"), "layolink")
	bound := len(os.Args) == 2 && os.Args[1] == "serve-storage"
	blank := false
	if bound {
		stage = "实际目录未初始化、缺少配对文件或权限不安全，请核对原 data 与 private，勿重新认领"
		require(data == "/data" && private == "/private/layolink" && os.Getenv("IMPORT_LEGACY") == "")
		blank = checkStorage(true)
		if storageSub != "" {
			data = filepath.Join(data, storageSub)
			private = filepath.Join("/private", storageSub, "layolink")
		}
	} else if len(os.Args) > 1 {
		if storageSub != "" {
			private = filepath.Join("/private", storageSub, "layolink")
		}
		if os.Args[1] == "probe" && probe(private, ip, port) {
			return
		}
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	stage = "数据卷不可写或已由另一个实例占用，请使用独立命名卷并停止重复实例"
	if bound {
		storageCode = "PAIR_LOCK"
	}
	if managedStorage {
		stage = "专用目录不可写或已有实例运行，请保持原目录并停止重复实例"
		verifyManagedPair()
	} else {
		must(os.MkdirAll(data, 0700))
	}
	lock := lockDir(data)
	defer lock.Close()
	stage = "配置卷不可写或安全配置损坏，请检查私有命名卷，勿删除已有卷"
	if bound {
		storageCode = "PAIR_VAULT"
	}
	openMode := storeDefault
	if managedStorage {
		stage = "专用配置目录或原密钥不可用，请保留原配对目录"
		manageVaultDirectory(blank)
		openMode = storeReopening
		if blank {
			openMode = storeEnrolling
		}
	}
	v := openVault(private, openMode)
	stage = "数据卷与配置卷不配对，或此项目已有数据。请核对 go_data、go_private，迁移请使用全新项目"
	if bound {
		storageCode = "PAIR_BIND"
	}
	if managedStorage {
		stage = "原数据与密钥绑定不符，请保留原配对目录"
	}
	link := v.bindChecked(data, os.Getenv("IMPORT_LEGACY") == "yes", managedStorage && !blank)
	if bound {
		if blank {
			must(v.save("claim-pending", link.ID))
		} else if !v.exists("admin") {
			var pending string
			must(v.load("claim-pending", &pending))
			require(same(pending, link.ID))
		}
	}
	stage = "旧卷读取或校验失败，请先停旧项目，确认只读挂载为原 sync_data 卷且可由 UID 1000 读取"
	imported := false
	if link.Migrated && !link.Ready {
		imported = migrate("/legacy", data)
	}
	stage = "数据库异常，请检查卷权限、空间及备份"
	if bound {
		storageCode = "PAIR_DB"
	}
	if managedStorage {
		beforeManagedDB(blank)
	}
	if storageSub != "" && blank {
		// A default POSIX ACL takes precedence over umask. Set the creation
		// mode explicitly before SQLite opens the new database.
		db, err := os.OpenFile(filepath.Join(data, "sync.db"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		must(err)
		policyErr := checkManagedOutput(db)
		must(db.Close())
		must(policyErr)
	}
	dbBinding := ""
	if managedStorage {
		require(len(link.ID) == 32 && activePairTag != "")
		dbBinding = hash("layolink-managed-v1:" + link.ID + ":" + activePairTag)
	}
	s := openStoreMode(filepath.Join(data, "sync.db"), openMode, dbBinding)
	defer s.Close()
	if !link.Ready {
		link.Ready = true
		must(v.save("volumes", link))
	}
	migrated := link.Migrated
	storageCode = ""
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
	if managedStorage {
		pairOK := managedHealthCheck()
		s.pairValid = func() bool { return pairOK() && v.routes.healthy() }
	}
	lan := new(managementTLS)
	lan.current.Store(&pair)
	admin, code := openConsole(host, s, v, certs, lan, migrated)
	admin.bound = bound
	adminSrv := tlsService(admin, &tls.Config{GetCertificate: lan.get, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true}, 10*time.Minute)
	publicSrv := tlsService(admin.services.handler(admin.withApps(s.syncHandler(activity))), &tls.Config{GetCertificate: admin.services.get, MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true}, 60*time.Second)
	stage = "端口监听失败，请检查管理和同步端口是否冲突"
	adminListener, err := net.Listen("tcp4", "0.0.0.0:"+port)
	must(err)
	defer adminListener.Close()
	// Accept native IPv6 on dual-stack bridges as well as IPv4 from Docker's
	// IPv6 host proxy on an IPv4-only bridge. Management stays IPv4-only.
	publicListener, err := net.Listen("tcp", ":8443")
	must(err)
	defer publicListener.Close()
	fmt.Printf("LayoLink %s · %s · 局域网管理 https://%s\n管理证书 SHA-256 %s\n", releaseVersion, revision, host, fp)
	if code != "" {
		fmt.Printf("一次性认领码 %s · 15 分钟内有效，仅限管理员本人使用，请勿转发日志\n", code)
	}
	if imported {
		fmt.Println("只读迁移已完成，原数据库未修改。")
	}
	go admin.pollFeeds()
	errs := make(chan error, 3)
	// An optional, separate TLS listener. It shares certificate rotation only,
	// never the sync or management HTTP handlers. No opt-in, no listening socket.
	var davSrv *http.Server
	if d := admin.dav; d.issue == "" {
		listener, err := net.Listen("tcp", ":"+davListenPort)
		if err != nil {
			d.issue = "listener"
			d.replace(nil)
			fmt.Println("WebDAV · 独立端口监听失败，转发已暂停。")
		} else {
			defer listener.Close()
			davSrv = tlsService(d, &tls.Config{GetCertificate: d.get, MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true}, 4*time.Hour)
			go func() { errs <- davSrv.ServeTLS(netutil.LimitListener(listener, 32), "", "") }()
		}
	} else if d.issue != "unmapped" {
		fmt.Println("WebDAV · 转发已暂停，请在管理后台检查配置。")
	}
	go func() { errs <- adminSrv.ServeTLS(netutil.LimitListener(adminListener, 16), "", "") }()
	go func() { errs <- publicSrv.ServeTLS(netutil.LimitListener(publicListener, 64), "", "") }()
	go lan.run(ctx, v, ip, activity)
	done := make(chan struct{})
	go func() {
		defer close(done)
		routesDone := make(chan struct{})
		go func() { defer close(routesDone); admin.services.run(ctx) }()
		backupsDone := make(chan struct{})
		go func() { defer close(backupsDone); admin.backups.run(ctx) }()
		certs.run(ctx)
		<-routesDone
		<-backupsDone
	}()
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
	if davSrv != nil {
		admin.dav.replace(nil)
		_ = davSrv.Close()
	}
	admin.services.close()
	_ = publicSrv.Shutdown(closing)
	_ = adminSrv.Shutdown(closing)
	select {
	case <-done:
	case <-closing.Done():
	}
}
