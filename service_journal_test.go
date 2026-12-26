package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestRouteJournalGrammar(t *testing.T) {
	dir := serviceDirectory("dav.example.test")
	if !routeDirectoryName.MatchString(dir) {
		t.Fatal("legacy directory rejected")
	}
	for _, name := range []string{"", dir[1:], dir + "/nested", dir + "\n", dir + "0", strings.ToUpper(dir),
		"service-" + strings.Repeat("F", 64), "service-" + strings.Repeat("g", 64), "service-../anything"} {
		if routeDirectoryName.MatchString(name) {
			t.Fatal("noncanonical route directory")
		}
	}
	for _, name := range []string{"", "master", "dns", "account", "forwarding", "previous/", "current\n", "0.pending\n",
		"Current", "schedule.json", "../current", ".pending", "+1.pending", strings.Repeat("1", 65) + ".pending",
		".new-42", "123.pending.bak", "456.pending/../", dir} {
		if routeRecord(name) {
			t.Fatal("noncanonical journal record")
		}
	}
	for _, name := range []string{"current", "previous", "schedule", "0.pending", strings.Repeat("1", 64) + ".pending"} {
		if !routeRecord(name) {
			t.Fatal("canonical journal record")
		}
	}
}

func TestRouteJournalAuthenticatedRecords(t *testing.T) {
	box := aead(bytes.Repeat([]byte{42}, 32))
	other := aead(bytes.Repeat([]byte{18}, 32))
	ca := testCA()
	domain := "dav.example.test"
	dir := serviceDirectory(domain)
	pk, der, e := genKey()
	must(e)
	valid := bundle{Domain: domain, Cert: string(ca.sign([]string{domain}, pk.Public(), true)), Key: keyPEM(der)}
	seal := func(name string, v any) []byte {
		raw, err := json.Marshal(v)
		must(err)
		return box.Seal(nil, nil, raw, []byte(name))
	}
	good := map[string]any{
		"current": valid, "previous": valid, "156.pending": "156", "schedule": renewal{Next: time.Now(), Delay: 6 * time.Hour},
	}
	for name, v := range good {
		body := seal(name, v)
		if !validRouteRecord(box, dir, name, body) || validRouteRecord(other, dir, name, body) || validRouteRecord(box, dir+"x", name, body) {
			t.Fatal("valid record, vault or grouping policy")
		}
		if name == "current" && (validRouteRecord(box, serviceDirectory("other.example.test"), name, body) ||
			validRouteRecord(box, dir, "previous", body)) {
			t.Fatal("renamed or cross-domain bundle")
		}
		body[len(body)-1] ^= 1
		if validRouteRecord(box, dir, name, body) {
			t.Fatal("damaged record")
		}
	}
	_, wrong, e := genKey()
	must(e)
	for _, bad := range []struct {
		name  string
		value any
	}{
		{"schedule", renewal{}}, {"schedule", renewal{Next: time.Now(), Delay: -time.Second}},
		{"schedule", renewal{Next: time.Now(), Delay: 7 * time.Hour}}, {"schedule", M{"Unknown": 1}},
		{"156.pending", "157"}, {"156.pending", 156}, {"dns", "1"}, {"admin", valid},
		{"current", bundle{domain, valid.Cert, keyPEM(wrong)}},
		{"previous", bundle{domain, valid.Cert + "other bytes", valid.Key}},
		{"current", bundle{domain, valid.Cert, valid.Key + valid.Key}},
		{"current", bundle{domain, string(ca.sign([]string{"other.example.test"}, pk.Public(), false)), valid.Key}},
		{"current", bundle{domain, string(ca.sign([]string{domain, "also.example.test"}, pk.Public(), false)), valid.Key}},
		{"current", M{"Key": valid.Key, "Cert": valid.Cert, "Domain": domain, "Other": true}},
	} {
		if validRouteRecord(box, dir, bad.name, seal(bad.name, bad.value)) {
			t.Fatal("invalid sealed entry accepted")
		}
	}
	for _, body := range [][]byte{nil, make([]byte, box.Overhead()), make([]byte, maxRouteRecord+1), []byte("invalid"),
		box.Seal(nil, nil, []byte("{\"Next\":null,\"Next\":null,\"Delay\":0}"), []byte("schedule"))} {
		if validRouteRecord(box, dir, "schedule", body) {
			t.Fatal("invalid or oversized envelope")
		}
	}
}
