package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	dns "github.com/alibabacloud-go/alidns-20150109/v4/client"
	openapi "github.com/alibabacloud-go/darabonba-openapi/v2/utils"
	"github.com/alibabacloud-go/tea/dara"
	"golang.org/x/crypto/acme"
)

type dnsSettings struct {
	Domain, Zone, ID, Secret string
	Wait                     int
	Accepted                 bool
}

var dnsLabel = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

func validHost(host string) bool {
	if len(host) > 253 || net.ParseIP(host) != nil || !strings.Contains(host, ".") {
		return false
	}
	for _, part := range strings.Split(host, ".") {
		if !dnsLabel.MatchString(part) {
			return false
		}
	}
	return true
}

var credentialPart = regexp.MustCompile("^[a-zA-Z0-9+/=_-]{8,128}$")

func (c dnsSettings) valid() bool {
	return c.Accepted && validHost(c.Domain) && validHost(c.Zone) && strings.HasSuffix("."+c.Domain, "."+c.Zone) &&
		c.Wait >= 30 && c.Wait <= 1800 && credentialPart.MatchString(c.ID) && credentialPart.MatchString(c.Secret)
}

type bundle struct{ Domain, Cert, Key string }
type activeCert struct {
	domain string
	pair   tls.Certificate
}

func (a *activeCert) valid() bool {
	if a == nil {
		return false
	}
	n := time.Now()
	return !n.Before(a.pair.Leaf.NotBefore) && n.Before(a.pair.Leaf.NotAfter)
}
func (a *activeCert) due(domain string) bool {
	if !a.valid() || a.domain != domain {
		return true
	}
	leaf := a.pair.Leaf
	return time.Until(leaf.NotAfter) <= leaf.NotAfter.Sub(leaf.NotBefore)/3
}
func (b bundle) verify(roots *x509.CertPool) (*activeCert, error) {
	if !validHost(b.Domain) {
		return nil, errors.New("bad domain")
	}
	kp, err := tls.X509KeyPair([]byte(b.Cert), []byte(b.Key))
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(kp.Certificate[0])
	if err != nil {
		return nil, err
	}
	if len(leaf.DNSNames) != 1 || !strings.EqualFold(leaf.DNSNames[0], b.Domain) {
		return nil, errors.New("unexpected certificate name")
	}
	opt := x509.VerifyOptions{DNSName: b.Domain, Roots: roots, Intermediates: x509.NewCertPool()}
	for _, der := range kp.Certificate[1:] {
		crt, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		opt.Intermediates.AddCert(crt)
	}
	if _, err = leaf.Verify(opt); err != nil {
		return nil, err
	}
	kp.Leaf = leaf
	return &activeCert{b.Domain, kp}, nil
}
func genKey() (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	return key, der, err
}
func keyPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}

type renewal struct {
	Next  time.Time
	Delay time.Duration
}
type certificates struct {
	v      vault
	log    *activity
	active atomic.Pointer[activeCert]
	mu     sync.Mutex
	cfg    dnsSettings
	stage  string
	hint   string
	busy   bool
	plan   renewal
	wake   chan struct{}
	// Test dependencies are injected by Go tests only. No environment override for CA, DNS or trust.
	directory    string
	roots        *x509.CertPool
	dnsTransport dara.HttpClient
	pause        func(context.Context, time.Duration) error
	legacyTLS    string
	// Each virtual host has its own certificate and TXT journal. Only the
	// ACME account is shared. No copy of the RAM secret is persisted per host.
	accountVault *vault
	label        string
}

func newCertificates(v vault, a *activity) *certificates {
	c := &certificates{v: v, log: a, wake: make(chan struct{}, 1), stage: "等待配置", directory: acme.LetsEncryptURL, pause: pauseDNS}
	return c
}
func (c *certificates) init() {
	if c.v.exists("dns") {
		must(c.v.load("dns", &c.cfg))
		require(c.cfg.valid())
		c.stage = "等待检查"
	}
	if c.v.exists("schedule") {
		must(c.v.load("schedule", &c.plan))
	}
	for _, name := range []string{"current", "previous"} {
		var b bundle
		if !c.v.exists(name) {
			continue
		}
		if c.v.load(name, &b) == nil {
			if valid, err := b.verify(c.roots); err == nil {
				c.active.Store(valid)
				c.stage = "证书有效"
				break
			}
		}
		c.log.note("证书校验", "已跳过不可用的证书，请核对系统时间与持久卷。")
	}
	if a := c.active.Load(); a == nil || a.domain != c.cfg.Domain {
		if c.plan.Delay == 0 {
			c.plan.Next = time.Time{}
		}
	}
}
func (c *certificates) get(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	current := c.active.Load()
	if !current.valid() || !strings.EqualFold(hello.ServerName, current.domain) {
		return nil, errors.New("TLS unavailable")
	}
	return &current.pair, nil
}
func (c *certificates) status() M {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := M{"domain": c.cfg.Domain, "zone": c.cfg.Zone, "configured": c.cfg.valid(), "wait": c.cfg.Wait, "accepted": c.cfg.Accepted, "stage": c.stage, "hint": c.hint, "busy": c.busy, "failed": !c.busy && (c.plan.Delay > 0 || strings.Contains(c.stage, "失败")), "ready": false}
	if !c.plan.Next.IsZero() {
		m["next"] = c.plan.Next
	}
	if a := c.active.Load(); a != nil {
		m["serving"] = a.domain
		m["expires"] = a.pair.Leaf.NotAfter
		m["ready"] = a.valid()
	}
	return m
}
func (c *certificates) configure(b M) {
	c.mu.Lock()
	defer c.mu.Unlock()
	check(!c.busy, 409, "issuing")
	id, sk := strings.TrimSpace(str(b["access"])), strings.TrimSpace(str(b["secret"]))
	cfg := dnsSettings{strings.ToLower(strings.TrimSpace(str(b["domain"]))), strings.ToLower(strings.TrimSpace(str(b["zone"]))), id, sk, int(num(b["wait"])), b["accepted"] == true}
	if id == "" && sk == "" && cfg.Zone == c.cfg.Zone {
		cfg.ID = c.cfg.ID
		cfg.Secret = c.cfg.Secret
	}
	check(cfg.valid() && integer(b["wait"]), 422, "dns_config")
	if cfg != c.cfg {
		must(c.v.save("dns", cfg))
		c.cfg = cfg
		c.plan = renewal{}
		must(c.v.save("schedule", c.plan))
	}
	c.queueLocked()
}
func (c *certificates) retry() {
	c.mu.Lock()
	defer c.mu.Unlock()
	check(!c.busy, 409, "issuing")
	check(c.cfg.valid(), 422, "dns_config")
	c.queueLocked()
}
func (c *certificates) queueLocked() {
	c.stage = "等待检查"
	c.hint = ""
	c.plan.Next = time.Now()
	select {
	case c.wake <- struct{}{}:
	default:
	}
}
func (c *certificates) progress(stage, hint string) {
	c.mu.Lock()
	c.stage = stage
	c.hint = hint
	domain := c.cfg.Domain
	c.mu.Unlock()
	c.log.noteFor(domain, stage, hint)
	if c.label != "" {
		stage = c.label + " · " + stage
	}
	fmt.Println("证书 ·", stage, "·", hint)
}

// Never log upstream errors or their request details, including DNS TXT contents.
func (c *certificates) failure(stage, hint string, err error) bool {
	var coded interface{ GetCode() *string }
	var ae *acme.Error
	var de *net.DNSError
	switch {
	case errors.As(err, &coded) && coded.GetCode() != nil:
		switch *coded.GetCode() {
		case "InvalidAccessKeyId.NotFound", "InvalidAccessKeyId.Inactive", "SignatureDoesNotMatch":
			hint = "核对 RAM 密钥是否启用、两项是否匹配及 NAS 时间。"
		case "Forbidden.RAM", "Forbidden", "NoPermission", "AccessDenied":
			hint = "检查 RAM 用户对该解析区的 AddDomainRecord 和 DeleteDomainRecord 授权。"
		case "InvalidDomainName.NoExist", "DomainNotExist":
			hint = "该账号未托管此解析区，请核对主域名与账号。"
		case "InvalidRR.Duplicate", "DomainRecordDuplicate":
			hint = "记录已存在，请先核对解析审计，勿批量删除。"
		}
	case errors.As(err, &de):
		hint = "容器域名解析失败，请检查绿联 DNS 和出站网络。"
	case errors.As(err, &ae) && ae.StatusCode == 429:
		hint = "签发次数已受限，请等待自动重试，勿反复手动申请。"
	case errors.Is(err, context.DeadlineExceeded):
		hint = "请求超时，请检查 NAS 时间、DNS 与出站 HTTPS。"
	}
	c.progress(stage+"失败", hint)
	return false
}
func (c *certificates) run(ctx context.Context) {
	for {
		c.mu.Lock()
		configured := c.cfg.valid()
		until := time.Until(c.plan.Next)
		c.mu.Unlock()
		if !configured {
			until = 24 * time.Hour
		}
		select {
		case <-ctx.Done():
			return
		case <-c.wake:
		case <-time.After(until):
		}
		if ctx.Err() != nil {
			return
		}
		c.mu.Lock()
		if !c.cfg.valid() || c.busy || time.Now().Before(c.plan.Next) {
			c.mu.Unlock()
			continue
		}
		cfg := c.cfg
		c.busy = true
		c.mu.Unlock()
		c.finish(c.check(ctx, cfg))
	}
}

func (c *certificates) snapshot() dnsSettings {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg
}

func (c *certificates) finish(ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ok {
		c.plan = renewal{Next: time.Now().Add(12 * time.Hour)}
	} else {
		delay := min(6*time.Hour, max(15*time.Minute, 2*c.plan.Delay))
		c.plan = renewal{Next: time.Now().Add(delay), Delay: delay}
	}
	if c.v.save("schedule", c.plan) != nil {
		c.log.note("计划保存失败", "请检查配置卷权限和剩余空间。")
	}
	c.busy = false
}
func pauseDNS(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}
func (c *certificates) check(ctx context.Context, cfg dnsSettings) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = c.failure("证书任务", "配置或存储异常，请检查卷权限和系统时间。", nil)
		}
	}()
	return c.cycle(ctx, cfg)
}

// The root and child renewal loops may both be starting for the first time.
var accountMu sync.Mutex

func (c *certificates) accountKey() (*ecdsa.PrivateKey, error) {
	accountMu.Lock()
	defer accountMu.Unlock()
	v := c.v
	if c.accountVault != nil {
		v = *c.accountVault
	}
	var der []byte
	var err error
	if v.exists("account") {
		if err = v.load("account", &der); err != nil {
			return nil, err
		}
	} else {
		_, der, err = genKey()
		if err != nil {
			return nil, err
		}
		if err = v.save("account", der); err != nil {
			return nil, err
		}
	}
	return x509.ParseECPrivateKey(der)
}

func (c *certificates) dnsClient(cfg dnsSettings) (*dns.Client, error) {
	cli, err := dns.NewClient((&openapi.Config{}).SetAccessKeyId(cfg.ID).SetAccessKeySecret(cfg.Secret).SetEndpoint("alidns.aliyuncs.com").SetProtocol("https").SetConnectTimeout(10000).SetReadTimeout(30000).SetHttpClient(c.dnsTransport))
	if err != nil {
		return nil, err
	}
	// Keep structured error codes. Never log signed request details.
	cli.Client.DisableSDKError = dara.Bool(true)
	return cli, nil
}

func (c *certificates) cycle(ctx context.Context, cfg dnsSettings) (ok bool) {
	if !cfg.valid() {
		return c.failure("配置", "请核对域名、解析区、密钥与服务协议。", nil)
	}
	c.progress("本地预检", "正在检查证书与持久化配置。")
	cli, err := c.dnsClient(cfg)
	if err != nil {
		return c.failure("AliDNS 初始化", "请重新填写专用 RAM 凭据。", err)
	}
	clean := c.cleanup(cli)
	// Never start a new order if this route's protected journal could
	// not be checked, or a previously recorded challenge is still pending.
	if !clean && c.v.journal != nil {
		return c.failure("挑战清理", "请核对原证书目录和解析权限，已暂停本次签发。", nil)
	}
	if c.active.Load() == nil && c.legacyTLS != "" {
		raw, err := os.ReadFile(filepath.Join(c.legacyTLS, "bundle.json"))
		var b bundle
		if err == nil && json.Unmarshal(raw, &b) == nil {
			b.Domain = cfg.Domain
			if pair, err := b.verify(c.roots); err == nil {
				if err = c.v.save("current", b); err != nil {
					return c.failure("旧证书保存", "请检查配置卷空间和写权限。", err)
				}
				c.active.Store(pair)
				c.progress("旧证书已导入", "域名、密钥和证书链验证通过。")
			}
		}
	}
	if !c.active.Load().due(cfg.Domain) {
		if !clean {
			return c.failure("挑战清理", "请检查删除权限，已保留待清理记录编号。", nil)
		}
		c.progress("证书有效", "尚未进入续签窗口，继续使用当前证书。")
		return true
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(cfg.Wait)*time.Second+10*time.Minute)
	defer cancel()
	key, err := c.accountKey()
	if err != nil {
		return c.failure("账户校验", "请检查账户密钥完整性。", err)
	}
	api := &acme.Client{Key: key, DirectoryURL: c.directory, HTTPClient: &http.Client{Timeout: 45 * time.Second}, UserAgent: "LayoLink"}
	c.progress("ACME 账户", "正在连接 Let's Encrypt 并确认账户。")
	_, err = api.Register(ctx, &acme.Account{}, acme.AcceptTOS)
	if err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return c.failure("ACME 账户", "检查时间及 acme-v02.api.letsencrypt.org 出站 HTTPS。", err)
	}
	c.progress("证书下单", "正在请求单域名证书。")
	order, err := api.AuthorizeOrder(ctx, acme.DomainIDs(cfg.Domain))
	if err != nil || len(order.AuthzURLs) != 1 {
		return c.failure("证书下单", "核对域名、CAA、频率限制与网络。", err)
	}
	auth, err := api.GetAuthorization(ctx, order.AuthzURLs[0])
	if err != nil || auth.Identifier.Type != "dns" || auth.Identifier.Value != cfg.Domain {
		return c.failure("获取挑战", "请检查域名和 ACME 网络连接。", err)
	}
	if auth.Status != acme.StatusValid {
		var ch *acme.Challenge
		for _, candidate := range auth.Challenges {
			if candidate.Type == "dns-01" {
				ch = candidate
				break
			}
		}
		if ch == nil {
			return c.failure("获取挑战", "未获得 DNS-01 挑战。", nil)
		}
		val, err := api.DNS01ChallengeRecord(ch.Token)
		if err != nil {
			return c.failure("准备挑战", "请检查 ACME 账户。", err)
		}
		rr := strings.TrimSuffix("_acme-challenge."+cfg.Domain, "."+cfg.Zone)
		c.progress("添加 TXT", "正在添加独立挑战记录，不修改 DDNS。")
		added, err := cli.AddDomainRecord((&dns.AddDomainRecordRequest{}).SetDomainName(cfg.Zone).SetRR(rr).SetType("TXT").SetTTL(600).SetValue(val))
		if err != nil || added == nil || added.Body == nil || added.Body.RecordId == nil || !recordID.MatchString(*added.Body.RecordId) {
			return c.failure("添加 TXT", "核对 RAM 密钥、解析区、添加权限与 alidns.aliyuncs.com 出站网络。", err)
		}
		id := *added.Body.RecordId
		// Only remove the RecordId returned by this add. Never list records or replace a name.
		defer func() {
			if !c.remove(cli, id) {
				ok = false
				c.progress("清理 TXT 失败", "请核对删除权限和解析审计。下次只重试本次记录编号。")
			}
		}()
		if err = c.v.save(id+".pending", id); err != nil {
			return c.failure("保存挑战", "请检查配置卷写入权限。", err)
		}
		c.progress("等待 DNS 传播", fmt.Sprintf("等待 %d 秒后提交验证。", cfg.Wait))
		if err = c.pause(ctx, time.Duration(cfg.Wait)*time.Second); err != nil {
			return false
		}
		c.progress("DNS 验证", "正在等待签发机构核验 TXT。")
		if _, err = api.Accept(ctx, ch); err == nil {
			_, err = api.WaitAuthorization(ctx, order.AuthzURLs[0])
		}
		if err != nil {
			return c.failure("DNS 验证", "核对权威 DNS、挑战名称和 CNAME 委派，必要时延长等待时间。", err)
		}
	}
	c.progress("签发证书", "正在生成新私钥并等待证书链。")
	order, err = api.WaitOrder(ctx, order.URI)
	if err != nil {
		return c.failure("订单确认", "检查域名授权、CAA 和签发限制。", err)
	}
	priv, pkey, err := genKey()
	if err != nil {
		return c.failure("生成私钥", "请检查系统资源。", err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{cfg.Domain}}, priv)
	must(err)
	chain, _, err := api.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil {
		return c.failure("签发证书", "检查 CAA、签发限制与出站网络。", err)
	}
	b := bundle{Domain: cfg.Domain, Key: keyPEM(pkey)}
	for _, crt := range chain {
		b.Cert += string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: crt}))
	}
	pair, err := b.verify(c.roots)
	if err != nil {
		return c.failure("证书校验", "证书链、域名、时间或密钥不匹配，未替换原证书。", err)
	}
	prev := c.active.Load()
	if prev.valid() && prev.domain == cfg.Domain && !pair.pair.Leaf.NotAfter.After(prev.pair.Leaf.NotAfter) {
		return c.failure("证书校验", "新证书有效期没有延长，将保留原证书。", nil)
	}
	if prev.valid() {
		var old bundle
		if c.v.load("current", &old) == nil {
			if _, err = old.verify(c.roots); err == nil {
				if err = c.v.save("previous", old); err != nil {
					return c.failure("旧证书备份", "请检查配置卷可用空间。", err)
				}
			}
		}
	}
	if err = c.v.save("current", b); err != nil {
		return c.failure("写入证书", "请检查配置卷可用空间和写权限。", err)
	}
	c.active.Store(pair)
	c.progress("证书已加载", "新 TLS 连接已使用通过校验的证书。")
	if !clean {
		return c.failure("历史挑战清理", "请核对删除权限和解析审计。", nil)
	}
	return true
}

var recordID = regexp.MustCompile("^[0-9]{1,64}$")

func (c *certificates) remove(cli *dns.Client, id string) bool {
	_, err := cli.DeleteDomainRecord((&dns.DeleteDomainRecordRequest{}).SetRecordId(id))
	if err != nil {
		return false
	}
	if c.v.journal != nil {
		err = c.v.journal.remove(id + ".pending")
	} else {
		err = os.Remove(filepath.Join(c.v.dir, id+".pending"))
	}
	return err == nil || errors.Is(err, os.ErrNotExist)
}
func (c *certificates) cleanup(cli *dns.Client) bool {
	files, err := c.v.certificateNames()
	if err != nil {
		return false
	}
	ok := true
	for _, f := range files {
		if !strings.HasSuffix(f, ".pending") {
			continue
		}
		var id string
		if c.v.load(f, &id) != nil || !recordID.MatchString(id) || id+".pending" != f || !c.remove(cli, id) {
			ok = false
		}
	}
	return ok
}
