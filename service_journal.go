package main

import (
	"bytes"
	"crypto/cipher"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"regexp"
	"strings"
	"time"
)

// Only the managed parent owns a routeStorage. A child has no path-based
// fallback, no DNS credentials and no independent ACME account.
type routeStorage interface {
	open(domain string, create bool) routeJournal
	readBook() ([]byte, error)
	writeBook([]byte) error
	healthy() bool
}

type routeJournal interface {
	names() ([]string, error)
	read(string) ([]byte, error)
	write(string, []byte) error
	remove(string) error
}

func (v vault) certificateNames() ([]string, error) {
	if v.journal != nil {
		return v.journal.names()
	}
	files, err := os.ReadDir(v.dir)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(files))
	for i, f := range files {
		names[i] = f.Name()
	}
	return names, nil
}

const maxRouteRecord = 1 << 20

var routeDirectoryName = regexp.MustCompile("^service-[0-9a-f]{64}$")

func serviceDirectory(domain string) string { return "service-" + hash(domain) }

func pendingName(name string) bool {
	id, ok := strings.CutSuffix(name, ".pending")
	return ok && recordID.MatchString(id)
}

func routeRecord(name string) bool {
	return name == "current" || name == "previous" || name == "schedule" || pendingName(name)
}

// Check the exact envelopes produced by vault.save, including retained
// journals of removed rules. The original record name remains the AEAD
// associated data. An issued bundle also authenticates its directory name.
// Trust chain and time are intentionally evaluated separately at activation:
// an expired historical certificate must not preclude a safe renewal.
func validRouteRecord(box cipher.AEAD, dir, name string, sealed []byte) bool {
	if !routeDirectoryName.MatchString(dir) || !routeRecord(name) || len(sealed) <= box.Overhead() || len(sealed) > maxRouteRecord {
		return false
	}
	raw, err := box.Open(nil, nil, sealed, []byte(name))
	if err != nil {
		return false
	}
	defer clear(raw)
	exact := func(v any) bool {
		if json.Unmarshal(raw, v) != nil {
			return false
		}
		canonical, e := json.Marshal(v)
		defer clear(canonical)
		return e == nil && bytes.Equal(raw, canonical)
	}
	switch name {
	case "schedule":
		var plan renewal
		return exact(&plan) && !plan.Next.IsZero() && plan.Delay >= 0 && plan.Delay <= 6*time.Hour
	case "current", "previous":
		var b bundle
		if !exact(&b) || !validHost(b.Domain) || serviceDirectory(b.Domain) != dir {
			return false
		}
		key, certs := []byte(b.Key), []byte(b.Cert)
		defer clear(key)
		k, rest := pem.Decode(key)
		if k == nil || k.Type != "EC PRIVATE KEY" || len(rest) != 0 || len(k.Headers) != 0 ||
			!bytes.Equal(key, pem.EncodeToMemory(k)) {
			return false
		}
		private, e := x509.ParseECPrivateKey(k.Bytes)
		if e != nil || private.Curve != elliptic.P256() {
			return false
		}
		pair, e := tls.X509KeyPair(certs, key)
		if e != nil {
			return false
		}
		for i, der := range pair.Certificate {
			encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
			cert, e := x509.ParseCertificate(der)
			if e != nil || !bytes.HasPrefix(certs, encoded) ||
				(i == 0 && (len(cert.DNSNames) != 1 || !strings.EqualFold(cert.DNSNames[0], b.Domain))) {
				return false
			}
			certs = certs[len(encoded):]
		}
		return len(certs) == 0
	default:
		var id string
		return exact(&id) && id+".pending" == name
	}
}
