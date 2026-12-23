package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Older Dropbear on the target AX9000 reset the connection with the 1264-byte
// client proposal but accepted the 848-byte one. Use a conservative test
// budget, not a claim about a particular firmware's exact cutoff. Only read
// the framing of the initial SSH packet, even across fragmented reads.
type dropbearFixtureConn struct {
	net.Conn
	identified bool
	header     [4]byte
	seen       int
}

func (c *dropbearFixtureConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n == 0 || c.seen == len(c.header) {
		return n, err
	}
	data := b[:n]
	if !c.identified {
		end := bytes.IndexByte(data, '\n')
		if end < 0 {
			return n, err
		}
		data = data[end+1:]
		c.identified = true
	}
	c.seen += copy(c.header[c.seen:], data)
	if c.seen == len(c.header) && binary.BigEndian.Uint32(c.header[:]) > 1024-4 {
		_ = c.Conn.Close()
		return 0, io.ErrUnexpectedEOF
	}
	return n, err
}

func TestRouterHandshakeCode(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{errRouterKeyChanged, "port_key_changed"},
		{&ssh.AlgorithmNegotiationError{What: "host key"}, "port_algorithms"},
		{context.DeadlineExceeded, "port_timeout"},
		{&net.OpError{Op: "read", Err: errors.New("connection reset")}, "port_interrupted"},
		{io.EOF, "port_interrupted"},
		{io.ErrUnexpectedEOF, "port_interrupted"},
		{errors.New("ssh: unable to authenticate"), "port_password"},
		{errors.New("unrecognized remote data"), "port_handshake"},
	} {
		if got := routerHandshakeCode(fmt.Errorf("ssh: handshake failed: %w", tc.err)); got != tc.want {
			t.Fatalf("got %q, want %q", got, tc.want)
		}
	}
}

// Exercise the actual wire protocol exclusively over loopback.
func TestPinnedRouterSSH(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	must(err)
	raw, err := ssh.NewSignerFromKey(key)
	must(err)
	signer, err := ssh.NewSignerWithAlgorithms(raw.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoRSA})
	must(err)
	pin := ssh.FingerprintSHA256(signer.PublicKey())
	dummy := secret(18)
	for _, tc := range []struct {
		name, pin, pass, reply, code string
		login, sent                  bool
	}{
		{"changed host", fixturePin, dummy, "", "port_key_changed", false, false},
		{"wrong password", pin, "invalid", "", "port_password", true, false},
		{"open", pin, dummy, "LLPORTS 1\ntcp 20100 open\nOK\n", "", true, true},
		{"prefer SHA-2", pin, dummy, "LLPORTS 1\ntcp 20100 open\nOK\n", "", true, true},
		{"invalid reply", pin, dummy, "unrelated diagnostics\n", "port_unknown", true, true},
		{"excess output", pin, dummy, strings.Repeat("x", 8200), "port_unknown", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var attempted atomic.Int32
			config := &ssh.ServerConfig{
				ServerVersion: "SSH-2.0-dropbear",
				Config: ssh.Config{
					KeyExchanges: []string{ssh.KeyExchangeCurve25519},
					Ciphers:      []string{ssh.CipherAES128CTR, ssh.CipherAES256CTR},
					MACs:         []string{ssh.HMACSHA256},
				},
				PasswordCallback: func(md ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
					attempted.Add(1)
					if md.User() != "root" || string(pass) != dummy {
						return nil, errors.New("denied")
					}
					return nil, nil
				},
			}
			if tc.name == "prefer SHA-2" {
				config.AddHostKey(raw)
			} else {
				config.AddHostKey(signer)
			}
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			must(err)
			defer listener.Close()
			observed := make(chan bool, 1)
			go func() {
				ok := false
				defer func() { observed <- ok }()
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
				server, chans, requests, err := ssh.NewServerConn(&dropbearFixtureConn{Conn: conn}, config)
				if err != nil {
					return
				}
				defer server.Close()
				if tc.name == "prefer SHA-2" {
					meta, ok := server.Conn.(ssh.AlgorithmsConnMetadata)
					if !ok || !in(meta.Algorithms().HostKey, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512) {
						return
					}
				}
				go ssh.DiscardRequests(requests)
				ch, received := <-chans
				if !received || ch.ChannelType() != "session" {
					return
				}
				session, rs, e := ch.Accept()
				if e != nil {
					return
				}
				defer session.Close()
				req, received := <-rs
				var command struct{ Command string }
				if !received || req.Type != "exec" || ssh.Unmarshal(req.Payload, &command) != nil || command.Command != "sh -s -- open tcp 20100 192.168.7.21 18443" {
					return
				}
				if req.Reply(true, nil) != nil {
					return
				}
				body, e := io.ReadAll(session)
				if e != nil || string(body) != ax9000Script || strings.Contains(string(body), dummy) {
					return
				}
				_, _ = io.WriteString(session.Stderr(), "simulated router diagnostics to discard")
				_, _ = io.WriteString(session, tc.reply)
				_, _ = session.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
				ok = true
			}()
			recorded := false
			call := routerCall{Operation: "open", Target: servicePort{"tcp", 20100}, NAS: "192.168.7.21", Gateway: "192.168.7.1", Fingerprint: tc.pin, SyncPort: 18443, beforeChange: func() { recorded = true }}
			live, code := routerSSH(t.Context(), call, tc.pass, func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr != "192.168.7.1:22" || network != "tcp4" {
					t.Fatal("untrusted destination")
				}
				return (&net.Dialer{}).DialContext(ctx, "tcp4", listener.Addr().String())
			})
			if code != tc.code {
				t.Fatalf("got %s, want %s", code, tc.code)
			}
			if (<-observed) != tc.sent || recorded != tc.sent || (attempted.Load() == 1) != tc.login {
				t.Fatal("unexpected authentication or change")
			}
			if code == "" && live[call.Target] != "open" {
				t.Fatal("incorrect readback")
			}
		})
	}
}
