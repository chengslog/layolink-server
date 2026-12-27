package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	qrcode "github.com/skip2/go-qrcode"
)

const layoBundle = "com.chengslog.chaoxi"
const appRoute = "/api/apps/layolink/"
const maxIPA = 256 << 20

type appRelease struct {
	Origin       string            `json:"origin,omitempty"`
	Version      string            `json:"version"`
	Build        string            `json:"buildVersion"`
	Date         time.Time         `json:"date"`
	Notes        string            `json:"localizedDescription"`
	Download     string            `json:"downloadURL"`
	Size         int64             `json:"size"`
	Digest       string            `json:"sha256"`
	MinOS        string            `json:"minOSVersion,omitempty"`
	Privacy      map[string]string `json:"-"`
	Entitlements []string          `json:"-"`
}
type appPermissions struct {
	Privacy      map[string]string `json:"privacy"`
	Entitlements []string          `json:"entitlements"`
}
type sourceApp struct {
	Name        string         `json:"name"`
	Bundle      string         `json:"bundleIdentifier"`
	Developer   string         `json:"developerName"`
	Description string         `json:"localizedDescription"`
	Download    string         `json:"downloadURL"`
	Icon        string         `json:"iconURL"`
	Versions    []appRelease   `json:"versions"`
	Permissions appPermissions `json:"appPermissions"`
}
type appSource struct {
	URL        string      `json:"sourceURL"`
	Name       string      `json:"name"`
	Identifier string      `json:"identifier"`
	Icon       string      `json:"iconURL"`
	Apps       []sourceApp `json:"apps"`
	News       []string    `json:"news"`
}

func (app sourceApp) source(base string) appSource {
	app.Icon = base + "icon.png"
	app.Versions = slices.Clone(app.Versions)
	for i := range app.Versions {
		app.Versions[i].Download = base + app.Versions[i].Download
	}
	app.Download = app.Versions[0].Download
	return appSource{base + "source.json", "叠应 · LayoLink", app.Bundle + ".private", app.Icon, []sourceApp{app}, []string{}}
}

type appKeys struct{ Read, PublishHash string }
type appCatalog struct {
	feeds  githubFeeds
	dir    string
	mu     sync.RWMutex
	upload sync.Mutex
	keys   appKeys
	app    sourceApp
	issue  string
}

var releasePath = regexp.MustCompile(`^[0-9.]+-[0-9]+-[0-9a-f]{16}/LayoLink\.ipa$`)

func loadApps(dir string, v vault) *appCatalog {
	a := &appCatalog{dir: dir, issue: "apps_folder"}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		if os.IsPermission(err) {
			a.issue = "apps_denied"
		}
		return a
	}
	a.feeds.load(v)
	a.issue = "apps_invalid"
	if err := v.load("app-keys", &a.keys); err != nil && !os.IsNotExist(err) {
		return a
	}
	f, err := os.OpenInRoot(dir, "source.json")
	if os.IsNotExist(err) {
		a.issue = ""
		return a
	}
	if err != nil {
		if os.IsPermission(err) {
			a.issue = "apps_denied"
		}
		return a
	}
	defer f.Close()
	var src appSource
	data, err := io.ReadAll(io.LimitReader(f, 8<<20))
	if err != nil || json.Unmarshal(data, &src) != nil || len(src.Apps) != 1 {
		return a
	}
	app := src.Apps[0]
	if app.Bundle != layoBundle || len(app.Versions) == 0 || len(a.keys.Read) != 64 {
		return a
	}
	for _, v := range app.Versions {
		if !releasePath.MatchString(v.Download) || !appVersion.MatchString(v.Version) {
			return a
		}
	}
	a.app = app
	a.issue = ""
	return a
}

func (a *appCatalog) status() M {
	feeds := a.feeds.view()
	a.mu.RLock()
	defer a.mu.RUnlock()
	// The phone advertises only the first entry as latest. Never substitute
	// an older file if the currently advertised package has disappeared.
	ready := false
	if a.issue == "" && len(a.app.Versions) > 0 && len(a.keys.Read) == 64 {
		v := a.app.Versions[0]
		if root, e := os.OpenRoot(a.dir); e == nil {
			defer root.Close()
			if st, e := root.Stat(v.Download); e == nil && st.Mode().IsRegular() && st.Size() == v.Size && v.Size > 0 {
				if f, e := root.Open(v.Download); e == nil {
					ready = true
					f.Close()
				}
			}
		}
	}
	return M{"packageReady": ready, "feeds": feeds, "issue": a.issue, "publishing": a.keys.PublishHash != "", "bundle": a.app.Bundle, "versions": a.app.Versions}
}
func (c *console) appAction(operation string) M {
	a := c.apps
	a.mu.Lock()
	defer a.mu.Unlock()
	check(a.issue == "", 422, a.issue)
	keys := a.keys
	result := M{"ok": true}
	switch operation {
	case "publisher":
		token := secret(32)
		keys.PublishHash = hash(token)
		result["publisher"] = token
	case "disable":
		keys.PublishHash = ""
	case "rotate":
		keys.Read = secret(32)
	case "link":
		active := c.certs.active.Load()
		check(active.valid() && len(a.app.Versions) > 0, 409, "apps_cert")
		link := a.base(active.domain, c.services.publicPort) + "source.json"
		qr, err := qrcode.New(link, qrcode.Medium)
		must(err)
		result["link"] = link
		result["qr"] = qr.Bitmap()
		return result
	default:
		check(false, 422, "invalid")
	}
	must(c.v.save("app-keys", keys))
	a.keys = keys
	return result
}
func (a *appCatalog) base(domain, port string) string {
	return "https://" + net.JoinHostPort(domain, port) + appRoute + "read/" + a.keys.Read + "/"
}

func (a *appCatalog) publisherOK(token string) bool {
	return bearer.MatchString(token) && same(a.keys.PublishHash, hash(token[7:]))
}

// Only a fixed operation and reason cross the authenticated API.
// Never send errno text, paths, form data, tokens or account details.
func appWrite(step string, err error) {
	if err != nil {
		check(false, http.StatusServiceUnavailable, "apps_write", M{"failure": backupCause(step, err)})
	}
}

func receiveIPA(w http.ResponseWriter, r *http.Request, dir string) (v appRelease) {
	r.Body = http.MaxBytesReader(w, r.Body, maxIPA+(128<<10))
	reader, err := r.MultipartReader()
	check(err == nil, 415, "invalid_ipa")
	var notes bool
	for {
		part, e := reader.NextPart()
		if e == io.EOF {
			break
		}
		check(e == nil, 400, "invalid_ipa")
		switch part.FormName() {
		case "ipa":
			validIPA(v.Size == 0 && strings.HasSuffix(strings.ToLower(part.FileName()), ".ipa"))
			f, e := os.OpenFile(filepath.Join(dir, "LayoLink.ipa"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			appWrite("create", e)
			digest := sha256.New()
			n, e := io.Copy(io.MultiWriter(f, digest), io.LimitReader(part, maxIPA+1))
			var syncErr error
			if e == nil {
				syncErr = f.Sync()
			}
			closeErr := f.Close()
			check(n <= maxIPA, 413, "too_large")
			appWrite("write", e)
			appWrite("sync", syncErr)
			appWrite("close", closeErr)
			validIPA(n > 0)
			v.Size = n
			v.Digest = fmt.Sprintf("%x", digest.Sum(nil))
		case "notes":
			validIPA(!notes && part.FileName() == "")
			notes = true
			b, e := io.ReadAll(io.LimitReader(part, 16385))
			validIPA(e == nil && len(b) <= 16384 && utf8.Valid(b) && !strings.ContainsRune(string(b), 0))
			encoded, err := json.Marshal(string(b))
			validIPA(err == nil && len(encoded) <= 60<<10)
			v.Notes = strings.TrimSpace(string(b))
		default:
			validIPA(false)
		}
	}
	validIPA(v.Size > 0)
	return
}

// Mirror the phone comparison: a higher build cannot undo a version downgrade.
func olderAppVersion(next, current string) bool {
	parts := func(version string) [3]int {
		var values [3]int
		for i, part := range strings.Split(version, ".") {
			values[i], _ = strconv.Atoi(part)
		}
		return values
	}
	a, b := parts(next), parts(current)
	return slices.Compare(a[:], b[:]) < 0
}

func (c *console) publishApp(w http.ResponseWriter, r *http.Request, admin bool) {
	a := c.apps
	token := r.Header.Get("Authorization")
	if !admin {
		a.mu.RLock()
		ok := a.publisherOK(token)
		a.mu.RUnlock()
		check(ok, 401, "unauthorized")
	}
	check(a.issue == "", 422, a.issue)
	check(a.upload.TryLock(), 409, "apps_busy")
	defer a.upload.Unlock()
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(10 * time.Minute))
	_ = rc.SetWriteDeadline(time.Now().Add(10 * time.Minute))
	stage, err := os.MkdirTemp(a.dir, ".upload-")
	appWrite("stage", err)
	defer os.RemoveAll(stage)
	meta := receiveIPA(w, r, stage)
	send(w, 201, c.commitIPA(stage, meta, admin, token))
}

func (c *console) commitIPA(stage string, meta appRelease, admin bool, token string) appRelease {
	a := c.apps
	id, v := inspectIPA(filepath.Join(stage, "LayoLink.ipa"))
	check(id == layoBundle, 422, "apps_bundle")
	check((meta.Version == "" || meta.Version == v.Version) && (meta.Build == "" || meta.Build == v.Build), 422, "github_build")
	if meta.Origin != "" && meta.Notes == "" {
		meta.Notes = fmt.Sprintf("叠应 %s（构建 %s）", v.Version, v.Build)
	}
	v.Origin = meta.Origin
	v.Size, v.Digest, v.Notes, v.Date = meta.Size, meta.Digest, meta.Notes, time.Now().UTC().Truncate(time.Second)
	folder := v.Version + "-" + v.Build + "-" + secret(8)
	v.Download = folder + "/LayoLink.ipa"
	appWrite("notes", atomicFile(filepath.Join(stage, "notes.txt"), []byte(v.Notes+"\n")))
	a.mu.Lock()
	defer a.mu.Unlock()
	if !admin {
		check(a.publisherOK(token), 401, "unauthorized")
	}
	app := a.app
	if len(app.Versions) == 0 {
		app = sourceApp{Name: "叠应", Developer: "LayoLink", Description: "叠应 · 私有更新", Bundle: id}
	} else {
		for _, old := range app.Versions {
			if old.Build == v.Build {
				check(old.Digest == v.Digest, 409, "apps_conflict")
				check(false, 409, "apps_duplicate")
			}
		}
		previous, _ := strconv.Atoi(app.Versions[0].Build)
		next, _ := strconv.Atoi(v.Build)
		check(next > previous && !olderAppVersion(v.Version, app.Versions[0].Version), 409, "apps_build")
	}
	permissions := appPermissions{Privacy: map[string]string{}, Entitlements: []string{}}
	for k, val := range app.Permissions.Privacy {
		permissions.Privacy[k] = val
	}
	for k, val := range v.Privacy {
		permissions.Privacy[k] = val
	}
	permissions.Entitlements = append(permissions.Entitlements, app.Permissions.Entitlements...)
	permissions.Entitlements = append(permissions.Entitlements, v.Entitlements...)
	slices.Sort(permissions.Entitlements)
	permissions.Entitlements = slices.Compact(permissions.Entitlements)
	app.Permissions = permissions
	app.Versions = append([]appRelease{v}, app.Versions...)
	raw, err := json.MarshalIndent(app.source(""), "", "  ")
	must(err)
	check(len(raw) < 8<<20, 413, "too_large")
	if a.keys.Read == "" {
		keys := a.keys
		keys.Read = secret(32)
		appWrite("keys", c.v.save("app-keys", keys))
		a.keys = keys
	}
	// source.json is the commit point. Never serve unlisted or staging files.
	appWrite("publish", durableRename(stage, filepath.Join(a.dir, folder)))
	appWrite("index", atomicFile(filepath.Join(a.dir, "source.json"), raw))
	a.app = app
	return v
}

func (c *console) withApps(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, appRoute) {
			next.ServeHTTP(w, r)
			return
		}
		defer handle(w, c.log)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		check(r.URL.RawQuery == "" && r.URL.RawPath == "", 404, "not_found")
		route := strings.TrimPrefix(r.URL.Path, appRoute)
		if route == "releases" && r.Method == "POST" {
			c.publishApp(w, r, false)
			return
		}
		a := c.apps
		if route == "latest" && r.Method == "GET" {
			c.s.paired(r)
			a.mu.RLock()
			defer a.mu.RUnlock()
			check(a.issue == "" || a.issue == "apps_folder", 503, a.issue)
			if len(a.app.Versions) == 0 {
				w.WriteHeader(204)
				return
			}
			v := a.app.Versions[0]
			build, _ := strconv.Atoi(v.Build)
			base := a.base(strings.ToLower(r.TLS.ServerName), c.services.publicPort)
			send(w, 200, M{"version": v.Version, "build": build, "notes": v.Notes, "sourceURL": base + "source.json", "downloadURL": base + v.Download})
			return
		}
		check(in(r.Method, "GET", "HEAD") && strings.HasPrefix(route, "read/"), 404, "not_found")
		key, name, _ := strings.Cut(strings.TrimPrefix(route, "read/"), "/")
		a.mu.RLock()
		ok := same(a.keys.Read, key) && len(a.app.Versions) > 0
		app, base := a.app, a.base(strings.ToLower(r.TLS.ServerName), c.services.publicPort)
		a.mu.RUnlock()
		check(ok, 404, "not_found")
		switch name {
		case "source.json":
			public := app.source(base)
			for i := range public.Apps[0].Versions {
				public.Apps[0].Versions[i].Origin = ""
			}
			send(w, 200, public)
		case "icon.png":
			b, e := resources.ReadFile("web/app-icon.png")
			must(e)
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(b)
		default:
			idx := slices.IndexFunc(app.Versions, func(v appRelease) bool { return v.Download == name })
			check(idx >= 0, 404, "not_found")
			f, e := os.OpenInRoot(a.dir, name)
			check(e == nil, 404, "not_found")
			defer f.Close()
			stat, e := f.Stat()
			check(e == nil && stat.Mode().IsRegular() && stat.Size() == app.Versions[idx].Size, 404, "not_found")
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", "attachment; filename=LayoLink.ipa")
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Minute))
			http.ServeContent(w, r, "LayoLink.ipa", stat.ModTime(), f)
		}
	})
}
