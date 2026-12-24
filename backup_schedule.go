package main

import (
	"context"
	"errors"
	"os"
	"sync"
	"time"
)

// The container is built FROM scratch. Scheduling uses a fixed UTC+8 clock,
// independent of the NAS, browser and availability of a zoneinfo database.
var backupZone = time.FixedZone("UTC+8", 8*60*60)

const backupSettings = "backup-schedule"

type backupPlan struct {
	Revision uint64
	At       string
	Keep     int
	Pass     string // only in the authenticated, encrypted private vault
	Next     time.Time
	Attempt  time.Time
	Issue    string
	Failure  *backupFailure  `json:",omitempty"`
	Files    []backupReceipt // oldest first, only files published by this installation
}

func (p backupPlan) nextTime(now time.Time) time.Time {
	clock, err := time.Parse("15:04", p.At)
	must(err)
	y, m, d := now.In(backupZone).Date()
	next := time.Date(y, m, d, clock.Hour(), clock.Minute(), 0, 0, backupZone)
	if !next.After(now) {
		next = next.AddDate(0, 0, 1)
	}
	return next
}

func validSchedule(at string, keep float64) bool {
	clock, err := time.Parse("15:04", at)
	return err == nil && clock.Format("15:04") == at && keep >= 1 && keep <= 90 && keep == float64(int(keep))
}

type backupScheduler struct {
	// op serializes on-demand exports, restores, settings and the timer. Never
	// hold mu or the console session lock during a background snapshot.
	op              sync.Mutex
	mu              sync.Mutex
	plan            backupPlan
	broken, running bool
	wake            chan struct{}
	dir             string
	v               vault
	s               store
	log             *activity
	now             func() time.Time
}

func newBackupScheduler(s store, v vault, log *activity, dir string) *backupScheduler {
	b := &backupScheduler{s: s, v: v, log: log, dir: dir, wake: make(chan struct{}, 1), now: time.Now}
	var p backupPlan
	err := v.load(backupSettings, &p)
	if errors.Is(err, os.ErrNotExist) {
		b.plan = backupPlan{At: "03:00", Keep: 14}
	} else if err != nil || !validSchedule(p.At, float64(p.Keep)) || (p.Pass != "" && (!passOK(p.Pass) || p.Next.IsZero())) {
		// A corrupt optional schedule must not prevent sync or manual recovery.
		b.broken = true
		b.plan = backupPlan{At: "03:00", Keep: 14, Issue: "schedule_config"}
		log.note("定时备份异常", "无法读取加密的备份计划，已暂停自动写入。请检查配置卷。")
	} else {
		b.plan = p
	}
	return b
}

func (b *backupScheduler) status() M {
	b.mu.Lock()
	p, running := b.plan, b.running
	b.mu.Unlock()
	dirErr := b.destination()
	mounted := dirErr == nil
	enabled := p.Pass != ""
	m := M{"revision": p.Revision, "enabled": enabled, "mounted": mounted, "running": running,
		"at": p.At, "keep": p.Keep, "issue": p.Issue}
	if enabled {
		m["next"] = p.Next
		m["queued"] = !running && !b.now().Before(p.Next)
	}
	if !mounted {
		if failure := folderFailure(dirErr); failure != nil {
			m["issue"], m["failure"] = "schedule_folder", failure
		} else if enabled {
			m["issue"] = "schedule_folder"
		}
	} else if p.Failure != nil && p.Issue != "" {
		m["failure"] = p.Failure
	}
	if !p.Attempt.IsZero() {
		m["attempt"] = p.Attempt
	}
	if n := len(p.Files); n > 0 {
		f := p.Files[n-1]
		m["last"], m["file"], m["bytes"] = f.At, f.Name, f.Size
	}
	return m
}

// Called only after LAN, login, origin and CSRF checks, under console.mu.
// The destination is fixed by the mount; the client cannot choose a path.
func (c *console) changeSchedule(input M) M {
	b := c.backups
	check(b.op.TryLock(), 409, "schedule_busy")
	notify := false
	defer func() {
		b.op.Unlock()
		// Wake the worker only after it can claim the operation lock.
		if notify {
			select {
			case b.wake <- struct{}{}:
			default:
			}
		}
	}()
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.plan
	check(!b.broken, 409, "schedule_config")
	rev, ok := input["revision"].(float64)
	check(ok && rev == float64(p.Revision), 409, "schedule_stale")
	now := b.now()
	switch input["operation"] {
	case "save":
		at, keep := str(input["at"]), num(input["keep"])
		check(validSchedule(at, keep), 422, "schedule_time")
		p.At, p.Keep = at, int(keep)
		if p.Pass == "" {
			pass := str(input["pass"])
			check(passOK(pass) && !c.matchesPassword(pass), 422, "backup_pass")
			p.Pass = pass
			p.Next = now // immediately verify the first backup, even before today's slot
		} else {
			check(str(input["pass"]) == "", 422, "invalid")
			if p.Next.After(now) {
				next := p.nextTime(now)
				if p.Issue == "" || p.Issue == "schedule_cleanup" || next.Before(p.Next) {
					p.Next = next
				}
			}
		}
		b.checkDestination()
		p.Revision++
	case "run":
		check(p.Pass != "", 409, "schedule_stale")
		check(p.Next.After(now), 409, "schedule_busy")
		p.Next = now
	case "disable":
		check(input["confirmed"] == true, 422, "confirm")
		p.Pass, p.Issue, p.Next, p.Failure = "", "", time.Time{}, nil
		p.Revision++
	default:
		check(false, 422, "invalid")
	}
	if err := b.v.save(backupSettings, p); err != nil {
		check(false, 503, "schedule_config", M{"failure": backupCause("config", err)})
	}
	b.plan = p
	if p.Pass == "" {
		c.log.note("定时备份", "已停用并移除保存的备份口令，已有文件保留。")
	} else {
		notify = true
	}
	return M{"ok": true}
}

func (b *backupScheduler) run(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		b.due(ctx)
		select {
		case <-ctx.Done():
			return
		case <-b.wake:
		case <-ticker.C:
		}
	}
}

func (b *backupScheduler) due(ctx context.Context) {
	if !b.op.TryLock() {
		return
	}
	defer b.op.Unlock()
	b.mu.Lock()
	p := b.plan
	if p.Pass == "" || b.now().Before(p.Next) || ctx.Err() != nil {
		b.mu.Unlock()
		return
	}
	b.running = true
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		b.running = false
		b.mu.Unlock()
	}()
	f, issue, failure := b.snapshot(ctx, p.Pass)
	// A cancelled job remains due so the next start catches up.
	if ctx.Err() != nil && issue != "" {
		return
	}
	p.Attempt, p.Issue, p.Failure = b.now(), issue, failure
	p.Next = p.nextTime(p.Attempt)
	if issue != "" {
		if retry := p.Attempt.Add(time.Hour); retry.Before(p.Next) {
			p.Next = retry
		}
	} else {
		p.Files = append(p.Files, f)
	}
	// Record the verified replacement durably before expiring any older file.
	if err := b.v.save(backupSettings, p); err != nil {
		p.Issue, p.Failure = "schedule_config", backupCause("config", err)
	} else if issue == "" && len(p.Files) > p.Keep {
		p.Files, p.Issue, p.Failure = b.prune(ctx, p.Files, p.Keep)
		if err := b.v.save(backupSettings, p); err != nil {
			p.Issue, p.Failure = "schedule_config", backupCause("config", err)
		}
	}
	b.mu.Lock()
	b.plan = p
	b.mu.Unlock()
	switch p.Issue {
	case "":
		b.log.note("定时备份", "加密快照已写入备份目录并通过解密校验。")
	case "schedule_cleanup":
		b.log.note("备份清理异常", "新快照已通过校验，部分旧文件保留。请检查目录和权限。")
	case "schedule_config":
		b.log.note("定时备份异常", "无法保存计划状态，请检查配置卷和剩余空间。")
	default:
		b.log.note("定时备份失败", "请在加密备份中查看原因和下次重试时间。已有备份未清理。")
	}
}
