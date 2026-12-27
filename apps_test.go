package main

import (
	"archive/zip"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"howett.net/plist"
)

func fixtureIPA(id, build, extra string, format int) []byte {
	return phoneIPA(id, "1.2.3", build, extra, format)
}
func phoneIPA(id, version, build, extra string, format int) []byte {
	info, err := plist.Marshal(map[string]any{
		"CFBundlePackageType": "APPL", "CFBundleExecutable": "ChaoXi", "CFBundleDisplayName": "叠应",
		"CFBundleName": "ChaoXi", "CFBundleSupportedPlatforms": []string{"iPhoneOS"},
		"CFBundleIdentifier": id, "CFBundleVersion": build, "CFBundleShortVersionString": version,
		"MinimumOSVersion": "17.0", "NSCameraUsageDescription": "扫描"}, format)
	must(err)
	ent, err := plist.Marshal(map[string]bool{"get-task-allow": true}, plist.XMLFormat)
	must(err)
	exe := make([]byte, 120)
	for i, n := range map[int]uint32{0: 0xfeedfacf, 4: 0x100000c, 12: 2, 16: 2, 20: 88, 32: 0x19, 36: 72, 104: 0x1d, 108: 16, 112: 120, 116: uint32(28 + len(ent))} {
		binary.LittleEndian.PutUint32(exe[i:], n)
	}
	for _, n := range []uint32{0xfade0cc0, uint32(28 + len(ent)), 1, 5, 20, 0xfade7171, uint32(8 + len(ent))} {
		exe = binary.BigEndian.AppendUint32(exe, n)
	}
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	add := func(name string, data []byte) { f, e := zw.Create(name); must(e); _, e = f.Write(data); must(e) }
	add("Payload/ChaoXi.app/Info.plist", info)
	add("Payload/ChaoXi.app/ChaoXi", append(exe, ent...))
	if extra != "" {
		add(extra, info)
	}
	must(zw.Close())
	return b.Bytes()
}
func TestAppCatalog(t *testing.T) {
	t.Setenv("HTTPS_PORT", "18443")
	base := t.TempDir()
	dir := filepath.Join(base, "Apps")
	must(os.Mkdir(dir, 0700))
	private := filepath.Join(base, "private")
	s := newTestStore(t, filepath.Join(base, "data"))
	token := secret(32)
	_, e := s.Exec("INSERT INTO devices(id,token,role) VALUES('phone',?,'reader')", hash(token))
	must(e)
	var c *console
	var handler http.Handler
	restart := func() {
		v := newVault(private)
		cert := newCertificates(v, &activity{})
		cert.active.Store(&activeCert{"sync.example.test", tls.Certificate{Leaf: &x509.Certificate{NotAfter: time.Now().Add(time.Hour)}}})
		c, _ = newConsole("192.168.1.2:18444", s, v, cert, false)
		c.apps = loadApps(dir, v)
		handler = c.services.handler(c.withApps(s.syncHandler(c.log)))
	}
	restart()
	const host = "https://sync.example.test:18443"
	const latest = host + appRoute + "latest"
	const releases = host + appRoute + "releases"
	call := func(url, key string, ipa []byte, status int) []byte {
		t.Helper()
		method, ctype := "GET", "application/json"
		var b bytes.Buffer
		if ipa != nil {
			method = "POST"
			m := multipart.NewWriter(&b)
			f, e := m.CreateFormFile("ipa", "../../demo.ipa")
			must(e)
			_, e = f.Write(ipa)
			must(e)
			must(m.WriteField("notes", "修复 <script>"))
			must(m.Close())
			ctype = m.FormDataContentType()
		} else if strings.HasSuffix(url, "/v1/init") {
			method = "POST"
			b.WriteString("{}")
		}
		req := httptest.NewRequest(method, strings.TrimPrefix(url, host), &b)
		req.Host = "sync.example.test:18443"
		req.TLS = &tls.ConnectionState{ServerName: "sync.example.test"}
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", ctype)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != status {
			t.Fatalf("got %d want %d", rr.Code, status)
		}
		return rr.Body.Bytes()
	}
	before := call(host+"/v1/init", token, nil, 200)
	call(latest, "", nil, 401)
	call(latest, token, nil, 204)
	publisher := c.appAction("publisher")["publisher"].(string)
	call(latest, publisher, nil, 401)
	const id = layoBundle
	first := fixtureIPA(id, "7", "", plist.BinaryFormat)
	call(releases, token, first, 401)
	for _, bad := range [][]byte{[]byte("invalid"), first[:40], fixtureIPA(id, "7", "../escape", plist.XMLFormat), fixtureIPA(id, "1.2", "", plist.XMLFormat), fixtureIPA(id, "8", "Payload/B.app/Info.plist", plist.XMLFormat), fixtureIPA(id, "8", "Payload/ChaoXi.app/Info.plist", plist.XMLFormat)} {
		call(releases, publisher, bad, 422)
	}
	files, e := os.ReadDir(dir)
	must(e)
	if len(files) != 0 {
		t.Fatal("failed upload persisted")
	}
	call(releases, publisher, first, 201)
	call(releases, publisher, first, 409)
	call(releases, publisher, phoneIPA(id, "1.2.2", "8", "", plist.XMLFormat), 409)
	call(releases, publisher, fixtureIPA("org.example.other", "8", "", plist.XMLFormat), 422)
	data := call(latest, token, nil, 200)
	var l struct {
		Version, Notes, SourceURL, DownloadURL string
		Build                                  int
	}
	must(json.Unmarshal(data, &l))
	if l.Build != 7 || l.Version != "1.2.3" || l.Notes != "修复 <script>" || strings.Contains(string(data), token) || strings.Contains(string(data), publisher) {
		t.Fatal("latest")
	}
	link := c.appAction("link")
	if link["link"] != l.SourceURL || len(link["qr"].([][]bool)) < 20 {
		t.Fatal("QR")
	}
	call(releases, c.apps.keys.Read, first, 401)
	call(latest, c.apps.keys.Read, nil, 401)
	call(strings.Replace(l.SourceURL, c.apps.keys.Read, token, 1), "", nil, 404)
	call(strings.Replace(l.SourceURL, "source.json", "../source.json", 1), "", nil, 404)
	call(strings.Replace(l.SourceURL, "source.json", "icon.png", 1), "", nil, 200)
	disk := filepath.Join(dir, "source.json")
	raw, e := os.ReadFile(disk)
	must(e)
	for _, key := range []string{token, publisher, c.apps.keys.Read} {
		if bytes.Contains(raw, []byte(key)) {
			t.Fatal("secret on disk")
		}
	}
	path := filepath.Join(dir, filepath.FromSlash(c.apps.app.Versions[0].Download))
	notes, e := os.ReadFile(filepath.Join(filepath.Dir(path), "notes.txt"))
	must(e)
	if strings.TrimSpace(string(notes)) != l.Notes {
		t.Fatal("notes")
	}
	// Force a commit failure after the IPA is staged. Readers keep the previous catalog.
	second := fixtureIPA(id, "8", "", plist.XMLFormat)
	must(os.Rename(disk, disk+".old"))
	must(os.Mkdir(disk, 0700))
	call(releases, publisher, second, 503)
	if !bytes.Equal(call(latest, token, nil, 200), data) {
		t.Fatal("partial release")
	}
	must(os.Remove(disk))
	must(os.Rename(disk+".old", disk))
	restart()
	if !bytes.Equal(call(latest, token, nil, 200), data) {
		t.Fatal("restart")
	}
	call(releases, publisher, second, 201)
	restart()
	var src appSource
	must(json.Unmarshal(call(l.SourceURL, "", nil, 200), &src))
	app := src.Apps[0]
	if len(app.Versions) != 2 || app.Versions[0].Build != "8" || app.Versions[1].Download != l.DownloadURL || app.Permissions.Privacy["NSCameraUsageDescription"] != "扫描" || app.Permissions.Entitlements[0] != "get-task-allow" {
		t.Fatal("source")
	}
	if !bytes.Equal(call(l.DownloadURL, "", nil, 200), first) || !bytes.Equal(call(app.Versions[0].Download, "", nil, 200), second) {
		t.Fatal("download")
	}
	if c.apps.status()["packageReady"] != true {
		t.Fatal("reopened legacy upload missing")
	}
	current := filepath.Join(dir, c.apps.app.Versions[0].Download)
	must(os.Rename(current, current+".held"))
	if c.apps.status()["packageReady"] != false {
		t.Fatal("missing latest hidden by older version")
	}
	must(os.WriteFile(current, []byte("short"), 0600))
	if c.apps.status()["packageReady"] != false {
		t.Fatal("truncated latest")
	}
	must(os.Remove(current))
	must(os.Rename(current+".held", current))
	c.appAction("rotate")
	c.appAction("disable")
	restart()
	call(l.SourceURL, "", nil, 404)
	call(l.DownloadURL, "", nil, 404)
	call(releases, publisher, first, 401)
	call(c.appAction("link")["link"].(string), "", nil, 200)
	if !bytes.Equal(before, call(host+"/v1/init", token, nil, 200)) {
		t.Fatal("sync changed")
	}
	_, e = s.Exec("UPDATE devices SET token=NULL")
	must(e)
	call(latest, token, nil, 401)
}
