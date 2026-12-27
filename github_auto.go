package main

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// No auto mode is inferred from pre-existing branch or artifact filters.
// Daily packaging can use a new ref each time. Branches only supply expected
// metadata, never authorization.
var (
	privateDaily     = regexp.MustCompile(`^daily-([1-9][0-9]{0,9})-[a-f0-9]{7,40}-[a-f0-9]{8}$`)
	publicDaily      = regexp.MustCompile(`^daily-([0-9]+\.[0-9]+\.[0-9]+)-([1-9][0-9]{0,9})$`)
	versionedPackage = regexp.MustCompile(`^LayoLink-([0-9]+\.[0-9]+\.[0-9]+)-([1-9][0-9]{0,9})-unsigned$`)
)

type ghActor struct {
	ID   int64
	Type string
}
type commitStatus struct {
	ID                          int64
	Creator                     ghActor
	Context, State, Description string
	Created                     time.Time `json:"created_at"`
}
type publication struct {
	RunID, StatusID int64
	Version, Build  string
	Candidate       ghCandidate
}

func (s githubFeed) eligible(r ghRun, now time.Time) bool {
	if !s.Auto || !s.Enabled || s.Since.IsZero() || !r.Created.After(s.Since) || r.Created.Before(now.Add(-24*time.Hour)) || r.Updated.Before(r.Created) || r.Updated.After(now) {
		return false
	}
	if r.ID <= 0 || r.Path != ".github/workflows/ios-check.yml" || strconv.FormatInt(r.Workflow, 10) != s.Workflow || r.Attempt != 1 || r.Event != "workflow_dispatch" || r.Status != "completed" || r.Conclusion != "success" {
		return false
	}
	if r.Repository != r.Head || strconv.FormatInt(r.Repository.ID, 10) != s.RepoID || !strings.EqualFold(r.Repository.Name, s.Repo) || r.PRs == nil || len(r.PRs) != 0 || r.Commit.ID != r.SHA || !ghSHA.MatchString(r.SHA) {
		return false
	}
	if r.Actor.Type != "User" || r.Trigger != r.Actor || strconv.FormatInt(r.Actor.ID, 10) != s.ActorID {
		return false
	}
	return privateDaily.MatchString(r.Branch) || (publicDaily.MatchString(r.Branch) && r.Title == "iOS package · "+r.Branch)
}

// Commit statuses are returned newest first. Only the newest matching record
// can grant approval. A newer pending/failure record cancels the grant.
func (api ghAPI) signal(r ghRun) (commitStatus, bool) {
	var records []commitStatus
	api.read("commits/"+r.SHA+"/statuses?per_page=100", &records)
	prefix := fmt.Sprintf("layolink/publish-ipa/v1/%d/1/", r.ID)
	for _, record := range records {
		if strings.HasPrefix(record.Context, prefix) {
			return record, record.ID > 0 && record.Creator == r.Actor && record.State == "success" && !record.Created.Before(r.Updated) && !record.Created.After(time.Now())
		}
	}
	return commitStatus{}, false
}

func (api ghAPI) confirmPublication(id int64) (publication, bool) {
	var none publication
	path := fmt.Sprintf("runs/%d", id)
	var r ghRun
	api.read(path, &r)
	if r.ID != id || !api.s.eligible(r, time.Now()) {
		return none, false
	}
	signal, ok := api.signal(r)
	if !ok {
		return none, false
	}
	var page artifactPage
	api.read(path+"/artifacts?per_page=100", &page)
	if page.Count != 1 || len(page.Artifacts) != 1 {
		return none, false
	}
	a := page.Artifacts[0]
	if a.ID <= 0 || a.Run.ID != id || a.Run.SHA != r.SHA || a.Run.Branch != r.Branch || a.Run.RepoID != r.Repository.ID || a.Run.HeadID != r.Head.ID {
		return none, false
	}
	if a.Expired || !a.Expires.After(time.Now()) || a.Created.Before(r.Created) || a.Created.After(signal.Created) || a.Size <= 0 || a.Size > maxIPA+(1<<20) || !ghDigest.MatchString(a.Digest) {
		return none, false
	}
	if signal.Context != fmt.Sprintf("layolink/publish-ipa/v1/%d/1/%d/%s", id, a.ID, r.SHA) {
		return none, false
	}
	digest, notes, _ := strings.Cut(signal.Description, " | ")
	if digest != a.Digest || len(notes) > 512 || strings.IndexFunc(notes, unicode.IsControl) >= 0 {
		return none, false
	}
	p := publication{RunID: id, StatusID: signal.ID}
	if m := publicDaily.FindStringSubmatch(r.Branch); m != nil {
		if a.Name != "LayoLink-unsigned" {
			return none, false
		}
		p.Version, p.Build = m[1], m[2]
	} else {
		name := versionedPackage.FindStringSubmatch(a.Name)
		if name == nil || name[2] != privateDaily.FindStringSubmatch(r.Branch)[1] {
			return none, false
		}
		p.Version, p.Build = name[1], name[2]
	}
	// Never use a commit message, branch or run title as release notes.
	notes = strings.TrimSpace(notes)
	if notes == "" {
		notes = fmt.Sprintf("叠应 %s（构建 %s）", p.Version, p.Build)
	}
	p.Candidate = ghCandidate{Run: strconv.FormatInt(id, 10), SHA: r.SHA, ArtifactID: a.ID, Name: a.Name, Digest: a.Digest, Size: a.Size, Notes: notes}
	return p, true
}

func (c *console) syncAutomatic(api ghAPI) {
	s := api.s
	now := time.Now()
	since := s.Since
	if limit := now.Add(-24 * time.Hour); since.Before(limit) {
		since = limit
	}
	var page struct {
		Runs []ghRun `json:"workflow_runs"`
	}
	api.read("workflows/"+s.Workflow+"/runs?event=workflow_dispatch&status=success&per_page=100&created="+url.QueryEscape(">"+since.Format(time.RFC3339)), &page)
	// Present only hints from the existing response. A dispatch may have
	// succeeded without any artifact or publication authorization.
	var newest time.Time
	for _, r := range page.Runs {
		if !s.eligible(r, now) || !r.Created.After(newest) {
			continue
		}
		newest = r.Created
		o := feedObservation{Run: strconv.FormatInt(r.ID, 10), Stage: "listed"}
		if m := publicDaily.FindStringSubmatch(r.Branch); m != nil {
			o.Version, o.Build = m[1], m[2]
		} else {
			o.Build = privateDaily.FindStringSubmatch(r.Branch)[1]
		}
		if slices.Contains(s.Processed, o.Run) {
			o.Stage = "processed"
		}
		s.observation = o
	}
	// Oldest eligible first. Process one per check to bound resource use.
	slices.Reverse(page.Runs)
	pending := false
	for _, r := range page.Runs {
		if !s.eligible(r, now) || slices.Contains(s.Processed, strconv.FormatInt(r.ID, 10)) {
			continue
		}
		latest := strconv.FormatInt(r.ID, 10) == s.observation.Run
		if _, ok := api.signal(r); !ok {
			if latest {
				s.observation.Stage = "unsigned"
			}
			continue
		}
		p, ok := api.confirmPublication(r.ID)
		if !ok {
			if latest {
				s.observation.Stage = "mismatch"
			}
			pending = true
			continue
		}
		if latest {
			s.observation.Stage = "matched"
			s.observation.Version = p.Version
			s.observation.Build = p.Build
		}
		c.publishAutomatic(api, p)
		return
	}
	s.Result = "未发现新的获准发布构建"
	if s.LastResult != "" {
		s.Result = s.LastResult
	}
	if pending {
		s.Result = "发布信号与运行或唯一有效产物不匹配，请核对摘要及保留期"
	}
}

func (c *console) publishAutomatic(api ghAPI, p publication) {
	s := api.s
	// Only terminal outcomes consume the run. A crash before vault persistence
	// is harmless because the shared catalog rejects duplicate builds.
	defer func() {
		if v := recover(); v != nil {
			err, ok := v.(problem)
			if !ok || !in(str(err.data["error"]), "apps_duplicate", "apps_conflict", "apps_build", "github_build", "invalid_ipa", "apps_bundle") {
				panic(v)
			}
			s.Result = feedErrors[str(err.data["error"])]
			if err.data["error"] == "apps_duplicate" {
				s.Success = time.Now().UTC().Format(time.RFC3339)
			}
		}
		s.LastResult = s.Result
		s.Processed = append([]string{p.Candidate.Run}, s.Processed...)
		if len(s.Processed) > 100 {
			s.Processed = s.Processed[:100]
		}
	}()
	v := c.pullCandidate(api, p.Candidate, &p)
	s.Success = time.Now().UTC().Format(time.RFC3339)
	s.Result = "已自动发布 " + v.Version + " (" + v.Build + ")"
}
