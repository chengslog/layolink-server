package main

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const feedFile = "github-feeds"

type githubFeeds struct {
	mu        sync.Mutex
	download  sync.Mutex // Bound temporary archives and decompression across repositories.
	sources   []githubFeed
	broken    bool
	transport http.RoundTripper
}

// Observation is transient display data, never a publication input or a vault field.
type feedObservation struct{ Run, Version, Build, Stage, Name string }
type githubFeed struct {
	observation                                                 feedObservation
	Auto                                                        bool
	RepoID, ActorID                                             string
	Since                                                       time.Time
	Processed                                                   []string
	ID, Repo, Workflow, Branch, Artifact, RunFilter             string
	Enabled                                                     bool
	Token                                                       string
	Candidate                                                   ghCandidate
	Approved, Build, Last, LastResult, Result, Checked, Success string
	Busy                                                        bool `json:"-"`
}
type ghCandidate struct {
	Run, SHA, Name, Digest, Notes, Key string
	ArtifactID, Size                   int64
}

func (f *githubFeeds) load(v vault) {
	if err := v.load(feedFile, &f.sources); err != nil && !os.IsNotExist(err) {
		f.broken = true
		f.sources = nil
	}
}
func (f *githubFeeds) view() M {
	f.mu.Lock()
	defer f.mu.Unlock()
	type sourceView struct {
		githubFeed
		Checking bool
		Latest   feedObservation
	}
	list := make([]sourceView, len(f.sources))
	for i, s := range f.sources {
		s.Token = ""
		s.Processed = nil
		list[i] = sourceView{s, s.Busy, s.observation}
	}
	return M{"broken": f.broken, "sources": list}
}
func (f *githubFeeds) index(id string) int {
	for i, s := range f.sources {
		if s.ID == id {
			return i
		}
	}
	return -1
}

var (
	repoPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$`)
	ghNumber    = regexp.MustCompile(`^[1-9][0-9]{0,17}$`)
	ghBranch    = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_./-]{0,180}$`)
	ghArtifact  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,150}\*?$`)
	ghToken     = regexp.MustCompile(`^github_pat_[a-zA-Z0-9_]{40,220}$`)
	ghDigest    = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	ghSHA       = regexp.MustCompile(`^[a-f0-9]{40}$`)
)

func (c *console) feedAction(b M) M {
	f := &c.apps.feeds
	f.mu.Lock()
	defer f.mu.Unlock()
	check(!f.broken && c.apps.issue == "", 409, "github_storage")
	id, op := str(b["id"]), str(b["operation"])
	i := f.index(id)
	list := append([]githubFeed{}, f.sources...)
	var s githubFeed
	if i >= 0 {
		s = list[i]
		check(!s.Busy, 409, "apps_busy")
	} else {
		require(id == "" && op == "save" && len(list) < 16)
		s.ID = secret(12)
		i = len(list)
		list = append(list, s)
	}
	switch op {
	case "save":
		repo, token := str(b["repo"]), str(b["credential"])
		if token == "" && repo == s.Repo {
			token = s.Token
		}
		require(repoPattern.MatchString(repo) && ghToken.MatchString(token))
		for _, other := range list {
			require(other.ID == s.ID || (!strings.EqualFold(other.Repo, repo) && other.Token != token))
		}
		next := githubFeed{ID: s.ID, Repo: repo, Token: token, Workflow: str(b["workflow"]), Branch: str(b["branch"]), Artifact: str(b["artifact"]), RunFilter: str(b["run"]), Enabled: str(b["enabled"]) == "on"}
		next.Auto = str(b["auto"]) == "on"
		if next.Auto {
			next.RepoID, next.ActorID = str(b["repoID"]), str(b["actorID"])
			check(ghNumber.MatchString(next.RepoID) && ghNumber.MatchString(next.ActorID) && ghNumber.MatchString(next.Workflow), 422, "github_identity")
			next.Branch, next.RunFilter, next.Artifact = "daily-*", "", "LayoLink-…unsigned"
			if next.Enabled {
				next.Since = time.Now().UTC()
				if s.Auto && s.Enabled && s.Repo == repo && s.Workflow == next.Workflow && s.ActorID == next.ActorID && s.RepoID == next.RepoID {
					next.Since, next.Processed = s.Since, s.Processed
				}
			}
		} else {
			require(ghNumber.MatchString(next.Workflow) && ghBranch.MatchString(next.Branch) && !strings.Contains(next.Branch, "..") && ghArtifact.MatchString(next.Artifact) && (next.RunFilter == "" || ghNumber.MatchString(next.RunFilter)))
		}
		if repo == s.Repo && s.Auto == next.Auto {
			next.Success = s.Success
			next.Last = s.Last
			next.LastResult = s.LastResult
			if s.Result == feedErrors["apps_conflict"] {
				next.Result = s.Result
			}
		}
		s = next
	case "delete":
		list = append(list[:i], list[i+1:]...)
	case "approve":
		check(!s.Auto && s.Enabled && same(s.Candidate.Key, str(b["key"])) && s.Approved == "", 409, "github_changed")
		s.Build = str(b["build"])
		n, e := strconv.ParseUint(s.Build, 10, 32)
		require(e == nil && n > 0 && strconv.FormatUint(n, 10) == s.Build && str(b["confirmed"]) == "on")
		s.Candidate.Notes = strings.TrimSpace(str(b["releaseNotes"]))
		require(len(s.Candidate.Notes) <= 4000 && !strings.ContainsRune(s.Candidate.Notes, 0))
		s.Approved = s.Candidate.Key
		s.Result = "已确认，等待拉取"
	case "check":
		require(s.Enabled)
	default:
		require(false)
	}
	if op != "delete" {
		list[i] = s
	}
	check(c.v.save(feedFile, list) == nil, 503, "github_storage")
	f.sources = list
	if op != "delete" && s.Enabled {
		c.startFeed(i)
	}
	return M{"ok": true}
}
func (c *console) pollFeeds() {
	f := &c.apps.feeds
	for {
		f.mu.Lock()
		for i := range f.sources {
			c.startFeed(i)
		}
		f.mu.Unlock()
		time.Sleep(5 * time.Minute)
	}
}

// Caller holds feeds.mu. Edits are excluded while this snapshot is in flight.
func (c *console) startFeed(i int) {
	f := &c.apps.feeds
	s := f.sources[i]
	if !s.Enabled || s.Busy || f.broken || c.apps.issue != "" {
		return
	}
	f.sources[i].Busy = true
	go func() {
		c.syncFeed(&s)
		f.mu.Lock()
		defer f.mu.Unlock()
		s.Checked = time.Now().UTC().Format(time.RFC3339)
		f.sources[f.index(s.ID)] = s
		if c.v.save(feedFile, f.sources) != nil {
			f.sources[f.index(s.ID)].Result = "检查结果保存失败，请检查私有目录"
		}
	}()
}
func (c *console) syncFeed(s *githubFeed) {
	s.observation = feedObservation{}
	defer func() {
		if r := recover(); r != nil {
			s.Result = "检查失败，请核对来源或存储空间"
			if p, ok := r.(problem); ok {
				code := str(p.data["error"])
				if reason := feedErrors[code]; reason != "" {
					s.Result = reason
					if s.Auto && code == "github_changed" {
						s.Result = "下载期间信号或产物变化，已停止发布"
					}
				}
				switch code {
				case "apps_duplicate":
					s.Success = time.Now().UTC().Format(time.RFC3339)
					fallthrough
				case "apps_conflict", "apps_build", "github_build", "invalid_ipa", "apps_bundle", "github_changed":
					if code != "github_build" && code != "github_changed" {
						s.Last, s.LastResult = s.Approved, s.Result
					}
					s.Approved = ""
					s.Candidate = ghCandidate{}
				}
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	api := ghAPI{ctx, s, c.apps.feeds.transport}
	if s.Auto {
		c.syncAutomatic(api)
		return
	}
	candidate := api.discover()
	s.observation = feedObservation{Run: candidate.Run, Name: candidate.Name, Stage: "artifact"}
	if s.Approved == "" {
		if candidate.Key == s.Last {
			s.Candidate = ghCandidate{}
			s.Result = s.LastResult
		} else {
			s.Candidate = candidate
			s.Result = "等待管理员确认此构建"
		}
		return
	}
	check(candidate.Key == s.Approved, 409, "github_changed")
	candidate.Notes = s.Candidate.Notes
	v := c.pullCandidate(api, candidate, nil)
	s.Success = time.Now().UTC().Format(time.RFC3339)
	s.Result = "已发布 " + v.Version + " (" + v.Build + ")"
	s.Last, s.LastResult = s.Approved, s.Result
	s.Approved = ""
	s.Candidate = ghCandidate{}
}

func (c *console) pullCandidate(api ghAPI, candidate ghCandidate, approval *publication) appRelease {
	a := c.apps
	check(a.feeds.download.TryLock(), 409, "apps_busy")
	defer a.feeds.download.Unlock()
	stage, err := os.MkdirTemp(a.dir, ".upload-")
	appWrite("stage", err)
	defer os.RemoveAll(stage)
	meta := api.download(stage, candidate)
	if approval != nil {
		// Re-read GitHub after the untrusted transfer, before committing to the catalog.
		fresh, ok := api.confirmPublication(approval.RunID)
		check(ok && fresh == *approval, 409, "github_changed")
		meta.Version, meta.Build = approval.Version, approval.Build
		meta.Origin += fmt.Sprintf(" · GitHub 状态 #%d", approval.StatusID)
	}
	check(a.upload.TryLock(), 409, "apps_busy")
	defer a.upload.Unlock()
	return c.commitIPA(stage, meta, true, "")
}

var feedErrors = map[string]string{
	"github_auth":     "令牌失效、无读取权限或请求已限流",
	"github_missing":  "找不到工作流、运行或产物，请检查权限和保留期",
	"github_network":  "网络或 GitHub 暂不可用，5 分钟后重试",
	"github_run":      "没有匹配的成功打包运行，请核对工作流、分支和运行编号",
	"github_expired":  "产物已过期、已删除或筛选不唯一",
	"github_changed":  "构建信息已变化，需重新确认",
	"github_download": "下载目标或产物摘要不可信",
	"github_build":    "IPA 构建号与确认值不一致，已停止发布",
	"apps_conflict":   "同一构建号内容不同，已暂停此版本，请核查后使用新构建号",
	"apps_duplicate":  "内容相同，已跳过重复版本",
	"apps_build":      "版本或构建号回退，已拒绝",
	"apps_busy":       "有其他版本正在发布，稍后重试",
	"apps_bundle":     "IPA 应用标识不匹配",
	"invalid_ipa":     "压缩包损坏、超限或 IPA 无效",
}

type ghAPI struct {
	ctx       context.Context
	s         *githubFeed
	transport http.RoundTripper
}

func (api ghAPI) get(path string, archive bool) io.ReadCloser {
	client := http.Client{Transport: api.transport, Timeout: 2 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if !strings.HasPrefix(path, "commits/") {
		path = "actions/" + path
	}
	target := "https://api.github.com/repos/" + api.s.Repo + "/" + path
	for hop := 0; hop <= 1; hop++ {
		req, e := http.NewRequestWithContext(api.ctx, "GET", target, nil)
		check(e == nil, 422, "github_download")
		if hop == 0 {
			req.Header.Set("Authorization", "Bearer "+api.s.Token)
		}
		req.Header.Set("Accept-Encoding", "identity")
		resp, e := client.Do(req)
		check(e == nil, 503, "github_network")
		if resp.StatusCode == 200 {
			return resp.Body
		}
		resp.Body.Close()
		switch resp.StatusCode {
		case 302:
			u, e := url.Parse(resp.Header.Get("Location"))
			check(archive && hop == 0 && e == nil && u.Scheme == "https" && u.User == nil && u.Fragment == "" && (u.Host == "results-receiver.actions.githubusercontent.com" || u.Host == "productionresultssa.blob.core.windows.net" || blobHost.MatchString(u.Host)), 422, "github_download")
			target = u.String()
		case 401, 403, 429:
			check(false, 403, "github_auth")
		case 404, 410:
			check(false, 404, "github_missing")
		default:
			check(resp.StatusCode < 500, 503, "github_network")
			check(false, 422, "github_download")
		}
	}
	panic("redirect")
}

var blobHost = regexp.MustCompile(`^productionresultssa[0-9]+\.blob\.core\.windows\.net$`)

func (api ghAPI) read(path string, v any) {
	r := api.get(path, false)
	defer r.Close()
	data, e := io.ReadAll(io.LimitReader(r, 2<<20))
	check(e == nil && len(data) < 2<<20 && json.Unmarshal(data, v) == nil, 503, "github_network")
}

type ghRepo struct {
	ID   int64
	Name string `json:"full_name"`
}
type ghRun struct {
	Actor                     ghActor
	Trigger                   ghActor `json:"triggering_actor"`
	Path                      string
	Title                     string    `json:"display_title"`
	Created                   time.Time `json:"created_at"`
	Updated                   time.Time `json:"updated_at"`
	ID                        int64
	Workflow                  int64 `json:"workflow_id"`
	Attempt                   int   `json:"run_attempt"`
	Event, Status, Conclusion string
	Branch                    string `json:"head_branch"`
	SHA                       string `json:"head_sha"`
	Repository                ghRepo
	Head                      ghRepo              `json:"head_repository"`
	PRs                       []json.RawMessage   `json:"pull_requests"`
	Commit                    struct{ ID string } `json:"head_commit"`
}

func (api ghAPI) discover() ghCandidate {
	s := api.s
	run := s.RunFilter
	if s.Approved != "" {
		run = s.Candidate.Run
	}
	if run == "" {
		var page struct {
			Runs []ghRun `json:"workflow_runs"`
		}
		api.read("workflows/"+s.Workflow+"/runs?event=workflow_dispatch&status=success&per_page=1&branch="+url.QueryEscape(s.Branch), &page)
		check(len(page.Runs) == 1, 404, "github_run")
		run = strconv.FormatInt(page.Runs[0].ID, 10)
	}
	path := "runs/" + run
	var r ghRun
	api.read(path, &r)
	// A successful dispatch only qualifies for review. Approval is local,
	// pinned to a specific repository, run, commit, artifact ID and digest.
	check(r.ID > 0 && strconv.FormatInt(r.ID, 10) == run && strconv.FormatInt(r.Workflow, 10) == s.Workflow, 422, "github_run")
	check(r.Attempt == 1 && r.Event == "workflow_dispatch" && r.Status == "completed" && r.Conclusion == "success", 422, "github_run")
	check(r.Branch == s.Branch && ghSHA.MatchString(r.SHA) && r.Commit.ID == r.SHA, 422, "github_run")
	check(r.Repository.ID > 0 && r.Head == r.Repository && strings.EqualFold(r.Repository.Name, s.Repo) && r.PRs != nil && len(r.PRs) == 0, 422, "github_run")
	var page artifactPage
	api.read(path+"/artifacts?per_page=100", &page)
	check(page.Count == len(page.Artifacts), 422, "github_expired")
	var c ghCandidate
	for _, a := range page.Artifacts {
		if a.Name != s.Artifact && !(strings.HasSuffix(s.Artifact, "*") && strings.HasPrefix(a.Name, strings.TrimSuffix(s.Artifact, "*"))) {
			continue
		}
		check(!a.Expired && c.Run == "" && a.ID > 0 && a.Run.ID == r.ID && a.Run.SHA == r.SHA, 422, "github_expired")
		check(a.Size > 0 && a.Size <= maxIPA+(1<<20) && len(a.Name) <= 255 && ghDigest.MatchString(a.Digest), 422, "github_download")
		c = ghCandidate{Run: run, SHA: r.SHA, ArtifactID: a.ID, Name: a.Name, Digest: a.Digest, Size: a.Size}
		raw, _ := json.Marshal([]any{s.ID, r.Repository.ID, c})
		c.Key = hash(string(raw))
	}
	check(c.Run != "", 404, "github_expired")
	return c
}

func (api ghAPI) download(dir string, c ghCandidate) appRelease {
	r := api.get(fmt.Sprintf("artifacts/%d/zip", c.ArtifactID), true)
	defer r.Close()
	tmp, e := os.CreateTemp(dir, ".artifact-")
	appWrite("stage", e)
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	h := sha256.New()
	n, e := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r, c.Size+1))
	check(e == nil, 503, "github_network")
	check(n == c.Size && fmt.Sprintf("sha256:%x", h.Sum(nil)) == c.Digest, 422, "github_download")
	z, e := zip.NewReader(tmp, n)
	validIPA(e == nil && len(z.File) == 1)
	f := z.File[0]
	validIPA(!api.s.Auto || f.Name == c.Name+".ipa")
	validIPA(f.Mode().IsRegular() && strings.HasSuffix(f.Name, ".ipa") && !strings.ContainsAny(f.Name, "/\\:\x00") && f.UncompressedSize64 <= maxIPA && f.Flags&1 == 0)
	in, e := f.Open()
	validIPA(e == nil)
	defer in.Close()
	out, e := os.OpenFile(filepath.Join(dir, "LayoLink.ipa"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	appWrite("create", e)
	h.Reset()
	n, e = io.Copy(io.MultiWriter(out, h), io.LimitReader(in, maxIPA+1))
	flush := out.Sync()
	closeErr := out.Close()
	validIPA(e == nil && n > 0 && uint64(n) == f.UncompressedSize64)
	appWrite("sync", flush)
	appWrite("close", closeErr)
	return appRelease{Origin: api.s.Repo + " · #" + c.Run + " · " + c.SHA, Build: api.s.Build, Notes: c.Notes, Size: n, Digest: fmt.Sprintf("%x", h.Sum(nil))}
}

type artifactPage struct {
	Count     int `json:"total_count"`
	Artifacts []struct {
		ID           int64
		Name, Digest string
		Expired      bool
		Expires      time.Time `json:"expires_at"`
		Created      time.Time `json:"created_at"`
		Size         int64     `json:"size_in_bytes"`
		Run          struct {
			RepoID int64  `json:"repository_id"`
			HeadID int64  `json:"head_repository_id"`
			Branch string `json:"head_branch"`
			ID     int64
			SHA    string `json:"head_sha"`
		} `json:"workflow_run"`
	}
}
