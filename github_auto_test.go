package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"howett.net/plist"
)

type fakeDaily struct {
	t                     *testing.T
	run, artifact, status M
	data                  []byte
	mode                  string
	reads                 int
}

func dailyFixture(t *testing.T, public bool, build int) *fakeDaily {
	id := build + 100
	branch := fmt.Sprintf("daily-%d-aaaaaaa-bbbbbbbb", build)
	name := fmt.Sprintf("LayoLink-1.2.3-%d-unsigned", build)
	repo := M{"id": 11, "full_name": "example/mobile"}
	if public {
		branch = fmt.Sprintf("daily-1.2.3-%d", build)
		name = "LayoLink-unsigned"
		repo = M{"id": 12, "full_name": "example/public"}
	}
	actor := M{"id": 77, "type": "User"}
	now := time.Now().UTC().Truncate(time.Second)
	created := now.Add(-10 * time.Minute)
	sha := fmt.Sprintf("%040x", id)
	run := M{"id": id, "workflow_id": 33, "run_attempt": 1, "event": "workflow_dispatch", "status": "completed", "conclusion": "success", "head_branch": branch, "head_sha": sha, "repository": repo, "head_repository": repo, "pull_requests": []M{}, "head_commit": M{"id": sha, "message": "PRIVATE INFORMATION"}, "actor": actor, "triggering_actor": actor, "path": ".github/workflows/ios-check.yml", "display_title": "iOS package · " + branch, "created_at": created, "updated_at": now.Add(-time.Minute)}
	data := zipFixture(name+".ipa", fixtureIPA(layoBundle, strconv.Itoa(build), "", plist.BinaryFormat))
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(data))
	artifact := M{"id": id + 1, "name": name, "digest": digest, "created_at": created.Add(time.Minute), "expires_at": now.Add(time.Hour), "size_in_bytes": len(data), "workflow_run": M{"id": id, "head_sha": sha, "head_branch": branch, "repository_id": repo["id"], "head_repository_id": repo["id"]}}
	status := M{"id": id + 2, "creator": actor, "state": "success", "context": fmt.Sprintf("layolink/publish-ipa/v1/%d/1/%d/%s", id, id+1, sha), "description": digest, "created_at": now}
	return &fakeDaily{t: t, run: run, artifact: artifact, status: status, data: data}
}

func (m *fakeDaily) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != "api.github.com" || r.Method != "GET" || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer github_pat_") {
		m.t.Error("unexpected request")
	}
	resp := &http.Response{StatusCode: 200, Header: http.Header{}, Body: http.NoBody}
	var data any
	prefix := "/repos/" + m.run["repository"].(M)["full_name"].(string)
	switch r.URL.Path {
	case prefix + "/actions/workflows/33/runs":
		if r.URL.Query().Get("branch") != "" || r.URL.Query().Get("created") == "" {
			m.t.Error("automatic run filter")
		}
		data = M{"workflow_runs": []M{m.run}}
	case fmt.Sprintf("%s/actions/runs/%d", prefix, m.run["id"]):
		data = m.run
	case prefix + "/commits/" + str(m.run["head_sha"]) + "/statuses":
		data = []M{m.status}
		if m.mode == "missing" {
			data = []M{}
		}
		if m.mode == "cancelled" || m.mode == "revoked" && m.reads > 0 {
			data = []M{{"context": m.status["context"], "state": "failure"}, m.status}
		}
	case fmt.Sprintf("%s/actions/runs/%d/artifacts", prefix, m.run["id"]):
		data = M{"total_count": 1, "artifacts": []M{m.artifact}}
		if m.mode == "ambiguous" {
			data = M{"total_count": 2, "artifacts": []M{m.artifact, m.artifact}}
		}
	case fmt.Sprintf("%s/actions/artifacts/%d/zip", prefix, m.artifact["id"]):
		m.reads++
		if m.mode == "network" {
			return nil, io.ErrUnexpectedEOF
		}
		resp.Body = io.NopCloser(bytes.NewReader(m.data))
		return resp, nil
	default:
		m.t.Error("unexpected fixture path", r.URL.Path)
	}
	b, e := json.Marshal(data)
	must(e)
	resp.Body = io.NopCloser(bytes.NewReader(b))
	return resp, nil
}

func TestAutomaticReleaseGuards(t *testing.T) {
	for _, mode := range []string{"missing", "cancelled", "revoked", "ambiguous", "actor", "trigger", "creator", "historical", "PR", "workflow", "path", "repository", "targeted", "rerun", "expired", "wrong-artifact", "wrong-digest", "wrong-run", "wrong-sha", "early", "failed", "wrong-build", "wrong-version"} {
		t.Run(mode, func(t *testing.T) {
			m := dailyFixture(t, true, 5)
			m.mode = mode
			other := M{"id": 55, "type": "User"}
			switch mode {
			case "actor":
				m.run["actor"] = other
			case "trigger":
				m.run["triggering_actor"] = other
			case "creator":
				m.status["creator"] = other
			case "historical":
				m.run["created_at"] = time.Now().Add(-2 * time.Hour)
			case "PR":
				m.run["pull_requests"] = []M{{"number": 1}}
			case "workflow":
				m.run["workflow_id"] = 44
			case "path":
				m.run["path"] = ".github/workflows/test.yml"
			case "repository":
				m.run["repository"].(M)["id"] = 13
			case "targeted":
				m.run["display_title"] = "iOS targeted · daily-1.2.3-5"
			case "rerun":
				m.run["run_attempt"] = 2
			case "expired":
				m.artifact["expired"] = true
			case "wrong-artifact":
				m.artifact["id"] = 44
			case "wrong-digest":
				m.status["description"] = "sha256:" + strings.Repeat("0", 64)
			case "wrong-run":
				m.artifact["workflow_run"].(M)["id"] = 144
			case "wrong-sha":
				m.status["context"] = str(m.status["context"]) + "a"
			case "early":
				m.status["created_at"] = m.run["created_at"]
			case "failed":
				m.run["conclusion"] = "failure"
			case "wrong-build", "wrong-version":
				branch := "daily-1.2.3-6"
				if mode == "wrong-version" {
					branch = "daily-1.2.4-5"
				}
				m.run["head_branch"] = branch
				m.run["display_title"] = "iOS package · " + branch
				m.artifact["workflow_run"].(M)["head_branch"] = branch
			}
			v := newVault(filepath.Join(t.TempDir(), "vault"))
			c := &console{v: v, apps: loadApps(t.TempDir(), v)}
			c.apps.feeds.transport = m
			s := githubFeed{Auto: true, Enabled: true, Since: time.Now().Add(-time.Hour), Repo: "example/public", RepoID: "12", ActorID: "77", Workflow: "33", Token: "github_pat_example"}
			c.syncFeed(&s)
			if mode == "missing" && (s.observation.Stage != "unsigned" || s.observation.Version != "1.2.3" || s.observation.Build != "5") {
				t.Fatal("unapproved hint")
			}
			if in(mode, "historical", "PR", "rerun", "targeted", "actor", "failed") && s.observation.Run != "" {
				t.Fatal("ineligible run shown")
			}
			if len(c.apps.app.Versions) != 0 || s.Success != "" {
				t.Fatal("unapproved release")
			}
			if !in(mode, "revoked", "wrong-build", "wrong-version") && m.reads != 0 {
				t.Fatal("unexpected download")
			}
		})
	}
}

func TestAutomaticReleaseAcrossBranches(t *testing.T) {
	v := newVault(filepath.Join(t.TempDir(), "vault"))
	dir := t.TempDir()
	c := &console{v: v, apps: loadApps(dir, v)}
	f := &c.apps.feeds
	for i, repo := range []string{"example/mobile", "example/public"} {
		c.feedAction(M{"operation": "save", "repo": repo, "workflow": "33", "auto": "on", "repoID": fmt.Sprint(11 + i), "actorID": "77", "credential": "github_pat_" + strings.Repeat("x", 60) + fmt.Sprint(i)})
		// Simulate one opt-in an hour ago, before any of the fixtures ran.
		f.sources[i].Enabled = true
		f.sources[i].Since = time.Now().Add(-time.Hour)
	}
	for i := range 4 {
		source := i % 2
		s := &f.sources[source]
		m := dailyFixture(t, source == 1, i+10)
		f.transport = m
		if i == 0 {
			m.mode = "network"
			c.syncFeed(s)
			if len(s.Processed) > 0 || s.Result != feedErrors["github_network"] {
				t.Fatal("retry lost")
			}
			m.mode = ""
		}
		if i == 1 {
			m.status["description"] = str(m.status["description"]) + " | 用户可见更新"
		}
		c.syncFeed(s)
		if len(c.apps.app.Versions) != i+1 {
			t.Fatal(i, s.Result)
		}
		latest := c.apps.app.Versions[0]
		expected := fmt.Sprintf("叠应 1.2.3（构建 %d）", i+10)
		if i == 1 {
			expected = "用户可见更新"
		}
		if latest.Notes != expected || latest.Build != strconv.Itoa(i+10) {
			t.Fatal("release metadata")
		}
		must(v.save(feedFile, f.sources))
		c.apps = loadApps(dir, v)
		f = &c.apps.feeds
		f.transport = m
		before := m.reads
		c.syncFeed(&f.sources[source])
		if m.reads != before || len(c.apps.app.Versions) != i+1 {
			t.Fatal("replayed")
		}
	}
	m := dailyFixture(t, false, 13)
	m.data = zipFixture(str(m.artifact["name"])+".ipa", fixtureIPA(layoBundle, "13", "", plist.XMLFormat))
	m.artifact["size_in_bytes"] = len(m.data)
	m.artifact["digest"] = fmt.Sprintf("sha256:%x", sha256.Sum256(m.data))
	m.status["description"] = m.artifact["digest"]
	f.transport = m
	c.syncFeed(&f.sources[0])
	c.syncFeed(&f.sources[0])
	if f.sources[0].Result != feedErrors["apps_conflict"] || len(c.apps.app.Versions) != 4 || m.reads != 1 {
		t.Fatal("conflict not paused")
	}
}

func TestLegacyFeedView(t *testing.T) {
	v := newVault(filepath.Join(t.TempDir(), "vault"))
	token := "github_pat_" + strings.Repeat("x", 60)
	old := []M{{"ID": "one", "Repo": "example/first", "Workflow": "33", "Token": token, "Branch": "demo", "Enabled": true, "Artifact": "demo"}, {"ID": "two", "Repo": "example/second", "Workflow": "55", "Auto": true, "Enabled": true, "ActorID": "99", "RepoID": "88", "Processed": []string{"50"}, "Token": token + "y"}}
	must(v.save(feedFile, old))
	before, e := os.ReadFile(filepath.Join(v.dir, feedFile))
	must(e)
	a := loadApps(t.TempDir(), v)
	a.feeds.sources[0].Busy = true
	a.feeds.sources[1].observation = feedObservation{Run: "51", Stage: "listed"}
	raw, e := json.Marshal(a.status())
	must(e)
	if bytes.Contains(raw, []byte(token)) || !bytes.Contains(raw, []byte(`"Checking":true`)) || !bytes.Contains(raw, []byte(`"Run":"51"`)) {
		t.Fatal("admin view")
	}
	after, e := os.ReadFile(filepath.Join(v.dir, feedFile))
	must(e)
	if !bytes.Equal(before, after) {
		t.Fatal("view rewrote settings")
	}
	must(v.save(feedFile, a.feeds.sources))
	b := loadApps(t.TempDir(), v)
	x, y := b.feeds.sources[0], b.feeds.sources[1]
	if x.Auto || !x.Enabled || x.Token != token || x.Branch != "demo" || !y.Auto || !y.Enabled || y.ActorID != "99" || y.RepoID != "88" || y.Processed[0] != "50" || y.observation.Run != "" || x.Busy {
		t.Fatal("source settings changed")
	}
}
