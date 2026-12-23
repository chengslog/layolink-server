package main

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

//go:embed router/ax9000.sh
var ax9000Script string

func runRouter(ctx context.Context, call routerCall, pass string) (routerReadback, string) {
	d := net.Dialer{Timeout: 5 * time.Second}
	return routerSSH(ctx, call, pass, d.DialContext)
}

type lanDial func(context.Context, string, string) (net.Conn, error)

var errRouterKeyChanged = errors.New("router key mismatch")

// The AX9000 pins a raw host key. Its Dropbear closes the connection on
// the much larger proposal that includes SSH certificate algorithms. Use
// explicit raw keys only here, leaving the exchange, cipher and MAC defaults
// unchanged. Keep the stock firmware's ssh-rsa signature as the last choice.
func ax9000SSHConfig(fingerprint string) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User: "root",
		HostKeyAlgorithms: []string{
			ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512,
			ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
			ssh.KeyAlgoED25519, ssh.KeyAlgoRSA,
		},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if !same(ssh.FingerprintSHA256(key), fingerprint) {
				return errRouterKeyChanged
			}
			return nil
		},
	}
}

// Never expose server banners or the underlying network error to the UI.
func routerHandshakeCode(err error) string {
	if errors.Is(err, errRouterKeyChanged) {
		return "port_key_changed"
	}
	var mismatch *ssh.AlgorithmNegotiationError
	if errors.As(err, &mismatch) {
		return "port_algorithms"
	}
	var network net.Error
	if errors.As(err, &network) {
		if network.Timeout() {
			return "port_timeout"
		}
		return "port_interrupted"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "port_interrupted"
	}
	if strings.Contains(err.Error(), "unable to authenticate") {
		return "port_password"
	}
	return "port_handshake"
}

// Each button press creates exactly one short-lived SSH connection. Do not
// keep passwords in the saved port book, a command line, logs or a session.
func routerSSH(ctx context.Context, call routerCall, pass string, dial lanDial) (routerReadback, string) {
	ip, err := netip.ParseAddr(call.NAS)
	gw, e := netip.ParseAddr(call.Gateway)
	if err != nil || e != nil || !ip.Is4() || !ip.IsPrivate() || !gw.Is4() || !netip.PrefixFrom(ip, 24).Contains(gw) || gw.As4()[3] != 1 || gw == ip || !validRouterPin(call.Fingerprint) || call.SyncPort < 1 || call.SyncPort > 65535 {
		return nil, "port_profile"
	}
	op, k := call.Operation, call.Target
	if op == "inspect" {
		k = servicePort{"none", 0}
	} else if (op != "open" && op != "close") || (k.Protocol != "tcp" && k.Protocol != "udp") || k.Port < 1024 || k.Port > 65535 || call.beforeChange == nil {
		return nil, "port_invalid"
	}
	addr := net.JoinHostPort(call.Gateway, "22")
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := dial(ctx, "tcp4", addr)
	if err != nil {
		return nil, "port_offline"
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	end, _ := ctx.Deadline()
	if conn.SetDeadline(end) != nil {
		return nil, "port_offline"
	}
	config := ax9000SSHConfig(call.Fingerprint)
	config.Auth = []ssh.AuthMethod{ssh.Password(pass)}
	transport, channels, requests, err := ssh.NewClientConn(conn, addr, config)
	if err != nil {
		return nil, routerHandshakeCode(err)
	}
	client := ssh.NewClient(transport, channels, requests)
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return nil, "port_session"
	}
	defer session.Close()
	// All arguments are enums, numeric ports and a canonical v4. No service
	// name, password, address from a form or shell fragment is interpolated.
	cmd := fmt.Sprintf("sh -s -- %s %s %d %s %d", op, k.Protocol, k.Port, ip.String(), call.SyncPort)
	session.Stdin = strings.NewReader(ax9000Script)
	var output portReply
	session.Stdout = &output
	session.Stderr = io.Discard
	if op != "inspect" {
		call.beforeChange()
	}
	err = session.Run(cmd)
	if output.overflow {
		return nil, "port_unknown"
	}
	return decodePorts(output.buf.String(), err == nil)
}

// Drain the stream but cap retained output. Never surface a banner, stderr,
// SSH error text or arbitrary router output in the console.
type portReply struct {
	buf      bytes.Buffer
	overflow bool
}

func (w *portReply) Write(b []byte) (int, error) {
	if w.overflow || len(b) > 8192-w.buf.Len() {
		w.overflow = true
		return len(b), nil
	}
	return w.buf.Write(b)
}

func decodePorts(output string, success bool) (routerReadback, string) {
	lines := strings.Split(strings.TrimSuffix(output, "\n"), "\n")
	if !success && len(lines) == 1 {
		code := strings.TrimPrefix(lines[0], "ERR ")
		if in(code, "profile", "lease", "busy", "conflict", "drift", "limit", "apply", "rollback") {
			return nil, "port_" + code
		}
	}
	if !success || len(lines) < 2 || lines[0] != "LLPORTS 1" || lines[len(lines)-1] != "OK" {
		return nil, "port_unknown"
	}
	live := routerReadback{}
	for _, line := range lines[1 : len(lines)-1] {
		fields := strings.Split(line, " ")
		if len(fields) != 3 || !in(fields[0], "tcp", "udp") || !in(fields[2], "open", "partial") {
			return nil, "port_unknown"
		}
		port, err := strconv.Atoi(fields[1])
		k := servicePort{fields[0], port}
		if err != nil || strconv.Itoa(port) != fields[1] || port < 1024 || port > 65535 || live[k] != "" || len(live) >= maxServices {
			return nil, "port_unknown"
		}
		live[k] = fields[2]
	}
	return live, ""
}
