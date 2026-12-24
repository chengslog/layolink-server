package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"howett.net/plist"
)

// Opt in only with a trusted local checkout. No production data, host CA
// installation, DNS changes, user accounts or executable device code needed.
func TestAppPublisher39(t *testing.T) {
	ios := os.Getenv("LAYOLINK_IOS_39")
	if ios == "" {
		t.Skip("set LAYOLINK_IOS_39 to the trusted iOS 5484e14 checkout")
	}
	root := filepath.Join(t.TempDir(), "LayoLink")
	apps := filepath.Join(root, "Apps")
	backup := filepath.Join(root, "backup")
	for _, dir := range []string{apps, backup, filepath.Join(root, "data")} {
		must(os.MkdirAll(dir, 0700))
	}
	marker := filepath.Join(backup, "fixture.age")
	must(os.WriteFile(marker, []byte("untouched"), 0600))
	ca := testCA()
	certfile := filepath.Join(root, "ca.pem")
	must(os.WriteFile(certfile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.root.Raw}), 0600))
	key, der, err := genKey()
	must(err)
	pair, err := tls.X509KeyPair(ca.sign([]string{"localhost"}, key.Public(), false), []byte(keyPEM(der)))
	must(err)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.roots()}}, Timeout: 10 * time.Second}
	defer client.CloseIdleConnections()
	var server *httptest.Server
	var c *console
	address := "127.0.0.1:0"
	start := func() {
		listener, err := net.Listen("tcp4", address)
		must(err)
		address = listener.Addr().String()
		t.Setenv("HTTPS_PORT", fmt.Sprint(listener.Addr().(*net.TCPAddr).Port))
		v := newVault(filepath.Join(root, "private"))
		s := openStore(filepath.Join(root, "data", "sync.db"))
		certs := newCertificates(v, &activity{})
		certs.active.Store(&activeCert{"localhost", pair})
		c, _ = newConsole("127.0.0.1:18444", s, v, certs, false)
		c.apps = loadApps(apps, v)
		c.backups.dir = backup
		server = &httptest.Server{Listener: listener, Config: &http.Server{Handler: c.services.handler(c.withApps(s.syncHandler(c.log)))}, TLS: &tls.Config{Certificates: []tls.Certificate{pair}}}
		server.StartTLS()
	}
	stop := func() { server.Close(); must(c.s.Close()) }
	start()
	defer stop()
	base := "https://localhost:" + c.services.publicPort
	latest := base + appRoute + "latest"
	publisher := str(c.appAction("publisher")["publisher"])
	paired := str(c.s.atomic(func(t tx) M { return t.admin("register", "phone39", "editor") })["token"])
	request := func(method, path, key, kind string, body io.Reader, want int) []byte {
		t.Helper()
		req, e := http.NewRequest(method, path, body)
		must(e)
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		if kind != "" {
			req.Header.Set("Content-Type", kind)
		}
		res, e := client.Do(req)
		if e != nil {
			t.Fatal("loopback TLS request failed")
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("status=%d want %d", res.StatusCode, want)
		}
		data, e := io.ReadAll(res.Body)
		must(e)
		return data
	}
	request("GET", latest, paired, "", nil, 204)
	request("GET", latest, publisher, "", nil, 401)
	first := phoneIPA(layoBundle, "0.9.2", "39", "", plist.BinaryFormat)
	filename := filepath.Join(root, "LayoLink-unsigned.ipa")
	must(os.WriteFile(filename, first, 0600))
	publish := func(token string, ok bool) {
		cmd := exec.Command("python", "-B", filepath.Join(ios, "Tools", "publish.py"), filename)
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "LAYOLINK_PUBLISH_URL="+base, "LAYOLINK_PUBLISH_TOKEN="+token, "LAYOLINK_CA_FILE="+certfile)
		out, err := cmd.CombinedOutput()
		if ok && (err != nil || !bytes.Contains(out, []byte("NAS accepted 0.9.2 39"))) {
			t.Fatal("iOS 39 uploader failed")
		}
		if !ok && (err == nil || !bytes.Contains(out, []byte("HTTP 401"))) {
			t.Fatal("pairing token accepted for upload")
		}
	}
	publish(paired, false)
	publish(publisher, true)
	t.Log("publish.py rejected paired upload (401), NAS accepted 0.9.2 39")
	notes, err := os.ReadFile(filepath.Join(ios, "ReleaseNotes.txt"))
	must(err)
	verify := func(version string, build int, expectedNotes string, ipa []byte) string {
		data := request("GET", latest, paired, "", nil, 200)
		var release struct {
			Version, Notes, SourceURL, DownloadURL string
			Build                                  int
		}
		must(json.Unmarshal(data, &release))
		if len(data) > 64<<10 || release.Version != version || release.Build != build || release.Notes != expectedNotes || bytes.Contains(data, []byte(paired)) || bytes.Contains(data, []byte(publisher)) {
			t.Fatal("client contract")
		}
		for action, target := range map[string]string{"source": release.SourceURL, "install": release.DownloadURL} {
			if !strings.HasPrefix(target, base+appRoute+"read/") || strings.ContainsAny(target, "?#%+&=") {
				t.Fatal("origin or encoding")
			}
			for _, value := range []string{target, url.QueryEscape(target)} {
				link, e := url.Parse("sidestore://" + action + "?url=" + value)
				must(e)
				if link.Host != action || link.Query().Get("url") != target {
					t.Fatal("deep link round trip")
				}
			}
		}
		var src appSource
		must(json.Unmarshal(request("GET", release.SourceURL, "", "", nil, 200), &src))
		v := src.Apps[0].Versions[0]
		got := request("GET", release.DownloadURL, "", "", nil, 200)
		if v.Version != version || v.Build != fmt.Sprint(build) || v.Download != release.DownloadURL || v.Size != int64(len(got)) || v.Digest != fmt.Sprintf("%x", sha256.Sum256(got)) || !bytes.Equal(ipa, got) {
			t.Fatal("package verification")
		}
		t.Logf("%s (%d), source and both deep links OK, %d bytes, SHA-256 %s", version, build, len(got), v.Digest)
		return release.DownloadURL
	}
	old := verify("0.9.2", 39, strings.TrimSpace(string(notes)), first)
	second := phoneIPA(layoBundle, "0.9.3", "40", "", plist.BinaryFormat)
	var payload bytes.Buffer
	m := multipart.NewWriter(&payload)
	must(m.WriteField("notes", "next"))
	file, e := m.CreateFormFile("ipa", "LayoLink.ipa")
	must(e)
	_, e = file.Write(second)
	must(e)
	must(m.Close())
	request("POST", base+appRoute+"releases", publisher, m.FormDataContentType(), &payload, 201)
	current := verify("0.9.3", 40, "next", second)
	stop()
	start()
	if verify("0.9.3", 40, "next", second) != current || !bytes.Equal(request("GET", old, "", "", nil, 200), first) {
		t.Fatal("restart persistence")
	}
	b, e := os.ReadFile(marker)
	must(e)
	if string(b) != "untouched" || !c.backups.mounted() {
		t.Fatal("backup changed")
	}
	t.Log("fresh TLS listener, SQLite, vault and catalog reopened, old and new IPA intact, sibling backup unchanged")
}
