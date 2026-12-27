package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"howett.net/plist"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type mockActions struct {
	t         *testing.T
	mode      string
	archive   []byte
	downloads int
}

func zipFixture(name string, data []byte) []byte {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, e := z.Create(name)
	must(e)
	_, e = w.Write(data)
	must(e)
	must(z.Close())
	return b.Bytes()
}
func (m *mockActions) RoundTrip(r *http.Request) (*http.Response, error) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}, Body: http.NoBody}
	if r.URL.Host == "productionresultssa4.blob.core.windows.net" {
		if r.Header.Get("Authorization") != "" {
			m.t.Error("redirect leaked credentials")
		}
		m.downloads++
		resp.Body = io.NopCloser(bytes.NewReader(m.archive))
		return resp, nil
	}
	if r.URL.Host != "api.github.com" || r.URL.Scheme != "https" || r.Method != "GET" || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer github_pat_") {
		m.t.Error("invalid request")
	}
	if m.mode == "401" {
		resp.StatusCode = 401
		return resp, nil
	}
	if m.mode == "network" {
		return nil, io.ErrUnexpectedEOF
	}
	sha := strings.Repeat("b", 40)
	repo := M{"id": 1, "full_name": strings.Split(r.URL.Path, "/")[2] + "/" + strings.Split(r.URL.Path, "/")[3]}
	var body any
	switch {
	case strings.HasSuffix(r.URL.Path, "/runs"):
		body = M{"workflow_runs": []M{{"id": 8}}}
	case strings.HasSuffix(r.URL.Path, "/runs/8"):
		run := M{"id": 8, "workflow_id": 33, "run_attempt": 1, "event": "workflow_dispatch", "status": "completed", "conclusion": "success", "head_branch": "daily-42", "head_sha": sha, "repository": repo, "head_repository": repo, "pull_requests": []M{}, "head_commit": M{"id": sha, "message": "更新说明"}}
		switch m.mode {
		case "PR":
			run["event"] = "pull_request"
		case "branch":
			run["head_branch"] = "main"
		case "failed":
			run["conclusion"] = "failure"
		case "rerun":
			run["run_attempt"] = 2
		case "workflow":
			run["workflow_id"] = 4
		case "fork":
			run["head_repository"] = M{"id": 2}
		}
		body = run
	case strings.HasSuffix(r.URL.Path, "/artifacts"):
		digest := fmt.Sprintf("sha256:%x", sha256.Sum256(m.archive))
		if m.mode == "digest" {
			digest = "sha256:" + strings.Repeat("a", 64)
		}
		body = M{"total_count": 1, "artifacts": []M{{"id": 3, "name": "LayoLink-unsigned", "expired": m.mode == "expired", "size_in_bytes": len(m.archive), "digest": digest, "workflow_run": M{"id": 8, "head_sha": sha}}}}
	case strings.HasSuffix(r.URL.Path, "/3/zip"):
		resp.StatusCode = 302
		host := "productionresultssa4.blob.core.windows.net"
		if m.mode == "redirect" {
			host += ".evil.test"
		}
		resp.Header.Set("Location", "https://"+host+"/file")
		return resp, nil
	default:
		m.t.Error("unexpected path")
	}
	data, _ := json.Marshal(body)
	resp.Body = io.NopCloser(bytes.NewReader(data))
	return resp, nil
}

func TestGitHubSources(t *testing.T) {
	v := newVault(filepath.Join(t.TempDir(), "private"))
	dir := t.TempDir()
	c := &console{v: v, apps: loadApps(dir, v)}
	ipa := fixtureIPA(layoBundle, "42", "", plist.BinaryFormat)
	m := &mockActions{t: t, archive: zipFixture("test.ipa", ipa)}
	c.apps.feeds.transport = m
	token := "github_pat_" + strings.Repeat("x", 60)
	s := githubFeed{ID: "1", Enabled: true, Token: token, Repo: "example/one", Workflow: "33", Branch: "daily-42", Artifact: "LayoLink-*"}
	for mode, code := range map[string]string{"PR": "github_run", "branch": "github_run", "workflow": "github_run", "failed": "github_run", "rerun": "github_run", "fork": "github_run", "401": "github_auth", "expired": "github_expired", "network": "github_network"} {
		m.mode = mode
		c.syncFeed(&s)
		if s.Result != feedErrors[code] || s.Candidate.Key != "" || m.downloads != 0 {
			t.Fatal(mode, s.Result)
		}
	}
	m.mode = ""
	c.syncFeed(&s)
	if s.Candidate.Key == "" || m.downloads != 0 {
		t.Fatal("implicit approval")
	}
	s.Build = "42"
	s.Approved = s.Candidate.Key
	m.mode = "network"
	c.syncFeed(&s)
	m.mode = "redirect"
	c.syncFeed(&s)
	if m.downloads != 0 || s.Approved == "" || s.Result != feedErrors["github_download"] {
		t.Fatal("redirect or retry")
	}
	m.mode = ""
	c.syncFeed(&s)
	if s.Success == "" || len(c.apps.app.Versions) != 1 || c.apps.app.Versions[0].Notes != "叠应 1.2.3（构建 42）" {
		t.Fatal(s.Result)
	}
	c.syncFeed(&s)
	if m.downloads != 1 {
		t.Fatal("duplicate download")
	}
	s.Repo = "example/two"
	s.ID = "2"
	s.Last = ""
	attempt := func(want string) {
		s.Last = ""
		c.syncFeed(&s)
		s.Approved = s.Candidate.Key
		c.syncFeed(&s)
		if s.Result != feedErrors[want] || len(c.apps.app.Versions) != 1 {
			t.Fatal(want, s.Result)
		}
	}
	attempt("apps_duplicate")
	m.archive = zipFixture("file.ipa", fixtureIPA(layoBundle, "42", "", plist.XMLFormat))
	attempt("apps_conflict")
	m.archive = zipFixture("../test.ipa", ipa)
	attempt("invalid_ipa")
	m.archive = []byte("corrupted")
	attempt("invalid_ipa")
	m.archive = zipFixture("file.ipa", ipa)
	s.Build = "43"
	attempt("github_build")
	m.mode = "digest"
	attempt("github_download")
	s.Approved = ""
	s.Last = ""
	m.mode = ""
	c.syncFeed(&s)
	s.Approved = s.Candidate.Key
	m.archive = zipFixture("different.ipa", ipa)
	c.syncFeed(&s)
	if s.Result != feedErrors["github_changed"] {
		t.Fatal("substituted artifact")
	}
	// Use the same actions as the authenticated console and reload the vault.
	wait := func(i int) githubFeed {
		f := &c.apps.feeds
		for range 1000 {
			f.mu.Lock()
			s := f.sources[i]
			f.mu.Unlock()
			if !s.Busy {
				return s
			}
			time.Sleep(time.Millisecond * 5)
		}
		t.Fatal("worker timeout")
		return githubFeed{}
	}
	for i, repo := range []string{"example/one", "example/two"} {
		c.feedAction(M{"operation": "save", "repo": repo, "workflow": "33", "branch": "daily-42", "artifact": "LayoLink-unsigned", "credential": token + fmt.Sprint(i), "enabled": "on"})
		src := wait(i)
		if i == 0 {
			c.feedAction(M{"operation": "approve", "id": src.ID, "build": "42", "confirmed": "on", "key": src.Candidate.Key})
			if wait(i).Result != feedErrors["apps_duplicate"] {
				t.Fatal("duplicate")
			}
		}
	}
	c.apps = loadApps(dir, v)
	raw, _ := json.Marshal(c.apps.status())
	sealed, _ := os.ReadFile(filepath.Join(v.dir, feedFile))
	if len(c.apps.feeds.sources) != 2 || bytes.Contains(raw, []byte(token)) || bytes.Contains(sealed, []byte(token)) {
		t.Fatal("vault")
	}
	c.feedAction(M{"operation": "delete", "id": wait(0).ID})
	if len(c.apps.app.Versions) != 1 || !strings.Contains(c.apps.app.Versions[0].Origin, "example/one") {
		t.Fatal("lost history")
	}
}
