package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Only the LAN console has this capability. Names stay on the NAS and are
// never interpolated into router commands. The router is authoritative.
type servicePort struct {
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
}

type serviceRule struct {
	servicePort
	Name  string `json:"name"`
	State string `json:"state"`
}

type portBook struct {
	Fingerprint string        `json:"fingerprint"`
	Revision    string        `json:"revision"`
	Checked     string        `json:"checked"`
	Pending     bool          `json:"pending"`
	Rules       []serviceRule `json:"rules"`
}

type routerCall struct {
	Operation                 string
	Target                    servicePort
	NAS, Gateway, Fingerprint string
	SyncPort                  int
	beforeChange              func()
}

type routerReadback map[servicePort]string
type routerRunner func(context.Context, routerCall, string) (routerReadback, string)

type portControl struct {
	// An operation can take several seconds. Never hold console.mu over SSH.
	mu                  sync.Mutex
	busy                sync.Mutex
	book                portBook
	broken              bool
	nas, gateway        string
	syncPort, adminPort int
	davLocalPort        int
	failed              []time.Time
	run                 routerRunner
}

const portFile = "nas-ports"
const maxServices = 32

// AX9000 profile: the LAN gateway is the .1 address of the configured NAS
// subnet. Neither the SSH host, user, SSH port nor the IPv6 target is an API
// parameter. Containers do not need host networking or NET_ADMIN.
func newPortControl(host string, v vault) *portControl {
	p := &portControl{run: runRouter}
	ip, port, _ := net.SplitHostPort(host)
	p.adminPort, _ = strconv.Atoi(port)
	p.syncPort, _ = strconv.Atoi(env("HTTPS_PORT", "18443"))
	addr, err := netip.ParseAddr(ip)
	if err == nil && addr.Is4() && addr.IsPrivate() && p.syncPort > 0 && p.syncPort <= 65535 {
		octets := addr.As4()
		// A local service can be reached through ADMIN_IP even if this
		// network does not match the AX9000 gateway profile.
		p.nas = addr.String()
		if octets[3] > 1 && octets[3] < 255 {
			octets[3] = 1
			p.gateway = netip.AddrFrom4(octets).String()
		}
	}
	if v.exists(portFile) {
		p.broken = v.load(portFile, &p.book) != nil || !validRouterPin(p.book.Fingerprint)
	}
	return p
}

func validRouterPin(s string) bool {
	raw, ok := strings.CutPrefix(s, "SHA256:")
	b, err := base64.RawStdEncoding.Strict().DecodeString(raw)
	return ok && len(raw) == 43 && err == nil && len(b) == 32
}

func (p *portControl) reserved() []int {
	return []int{2049, 2375, 2376, 3306, 3389, 5432, 5900, 6379, 9443, 9999, 18443, 18444, p.syncPort, p.adminPort}
}
func (p *portControl) permitted(k servicePort) bool {
	return (k.Protocol == "tcp" || k.Protocol == "udp") && k.Port >= 1024 && k.Port <= 65535 && !slices.Contains(p.reserved(), k.Port)
}

func (p *portControl) status() M {
	p.mu.Lock()
	defer p.mu.Unlock()
	return M{"gateway": p.gateway, "nas": p.nas, "broken": p.broken, "book": p.book, "reserved": p.reserved(), "limit": maxServices}
}

func (p *portControl) publish(v vault, next portBook) {
	next.Revision = secret(16)
	must(v.save(portFile, next))
	p.mu.Lock()
	p.book = next
	p.mu.Unlock()
}

func (b *portBook) index(k servicePort) int {
	return slices.IndexFunc(b.Rules, func(r serviceRule) bool { return r.servicePort == k })
}

// A lost final SSH reply must not be displayed as a successful change.
// A read-only refresh imports even rules missing from a restored NAS volume.
func (b *portBook) merge(live routerReadback) {
	for i, r := range b.Rules {
		value := live[r.servicePort]
		if value == "" {
			value = "closed"
		}
		b.Rules[i].State = value
	}
	for k, value := range live {
		if b.index(k) < 0 {
			b.Rules = append(b.Rules, serviceRule{k, "NAS 服务", value})
		}
	}
	slices.SortFunc(b.Rules, func(a, c serviceRule) int {
		if a.Port != c.Port {
			return a.Port - c.Port
		}
		return strings.Compare(a.Protocol, c.Protocol)
	})
	b.Checked = time.Now().UTC().Format(time.RFC3339)
	b.Pending = false
}

func (c *console) portAction(r *http.Request, b M) M {
	p := c.ports
	func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.authorize(r, true)
	}()
	check(p.busy.TryLock(), 409, "port_busy")
	defer p.busy.Unlock()
	check(p.gateway != "" && !p.broken, 409, "port_profile")
	book := p.book
	book.Rules = slices.Clone(book.Rules)
	revision, ok := b["revision"].(string)
	check(ok && revision == book.Revision, 409, "port_stale")
	op := str(b["operation"])
	check(in(op, "inspect", "open", "close", "forget"), 422, "port_invalid")
	for key := range b {
		check(in(key, "operation", "revision", "sshPassword", "fingerprint", "port", "protocol", "name", "confirmed"), 422, "port_invalid")
	}
	if op == "inspect" {
		check(b["port"] == nil && b["protocol"] == nil && b["name"] == nil, 422, "port_invalid")
	}
	first := book.Fingerprint == ""
	if first {
		check(op == "inspect", 409, "port_first")
		book.Fingerprint = strings.TrimSpace(str(b["fingerprint"]))
		check(validRouterPin(book.Fingerprint), 422, "port_pin")
	} else {
		// A changed key is never accepted or replaced from a web request.
		check(b["fingerprint"] == nil, 409, "port_pin")
	}
	call := routerCall{Operation: op, NAS: p.nas, Gateway: p.gateway, Fingerprint: book.Fingerprint, SyncPort: p.syncPort}
	if op != "inspect" {
		check(!book.Pending, 409, "port_pending")
		check(integer(b["port"]), 422, "port_invalid")
		k := servicePort{str(b["protocol"]), int(num(b["port"]))}
		check(p.permitted(k), 422, "port_invalid")
		call.Target = k
		idx := book.index(k)
		switch op {
		case "forget":
			check(idx >= 0 && book.Rules[idx].State == "closed" && b["confirmed"] == true, 409, "port_stale")
			book.Rules = slices.Delete(book.Rules, idx, idx+1)
			p.publish(c.v, book)
			return M{"ok": true}
		case "open":
			check(k.Protocol != "tcp" || (k.Port != p.davLocalPort && k.Port != 5006), 422, "dav_local_port")
			check(k.Protocol != "tcp" || c.services == nil || !c.services.targetPort(k.Port), 422, "route_private")
			name := strings.TrimSpace(str(b["name"]))
			check(name != "" && jslen(name) <= 40 && strings.IndexFunc(str(b["name"]), unicode.IsControl) < 0, 422, "port_name")
			check(idx < 0 || book.Rules[idx].State == "closed", 409, "port_duplicate")
			if idx < 0 {
				check(len(book.Rules) < maxServices, 409, "port_limit")
				book.Rules = append(book.Rules, serviceRule{k, name, "closed"})
			} else {
				book.Rules[idx].Name = name
			}
		case "close":
			check(idx >= 0 && in(book.Rules[idx].State, "open", "partial"), 409, "port_stale")
		}
		check(b["confirmed"] == true, 422, "confirm")
	}
	pass := str(b["sshPassword"])
	delete(b, "sshPassword")
	check(pass != "" && len(pass) <= 256 && !strings.ContainsAny(pass, "\r\n\x00"), 422, "port_password")
	now := time.Now()
	p.failed = slices.DeleteFunc(p.failed, func(t time.Time) bool { return now.Sub(t) >= 5*time.Minute })
	check(len(p.failed) < 3, 429, "port_slow")
	if op != "inspect" {
		// Journal the intent first. If the process dies after a remote change,
		// subsequent mutations stay disabled until a fresh readback.
		call.beforeChange = func() {
			book.Pending = true
			p.publish(c.v, book)
			book.Rules = slices.Clone(book.Rules)
		}
	}
	live, code := p.run(r.Context(), call, pass)
	pass = ""
	if code == "port_password" {
		p.failed = append(p.failed, now)
	}
	for k := range live {
		if !p.permitted(k) {
			code = "port_drift"
		}
	}
	if code == "" && (live == nil || (op == "open" && live[call.Target] != "open") || (op == "close" && live[call.Target] != "")) {
		code = "port_unknown"
	}
	if code != "" {
		// No journal is written if the host identity or login is rejected.
		// Once a change has started, insist on a fresh inspection.
		c.log.note("端口操作失败", "未确认端口状态，请在防火墙中重新核对。")
		check(false, 502, code)
	}
	p.failed = nil
	book.merge(live)
	p.publish(c.v, book)
	if op == "inspect" {
		c.log.note("NAS 端口", "已核对 AX9000 中叠应管理的附加规则。")
	} else {
		verb := map[string]string{"open": "放行", "close": "撤销"}[op]
		c.log.note("NAS 端口", fmt.Sprintf("已%s %s %d，并核对保存配置和运行规则。", verb, strings.ToUpper(call.Target.Protocol), call.Target.Port))
	}
	return M{"ok": true}
}
