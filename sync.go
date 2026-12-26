package main

import (
	"encoding/json"
	"encoding/json/jsontext"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

type activity struct {
	mu      sync.Mutex
	changes chan struct{}
	events  []M
	last    string
	devices map[string]time.Time
}

// The desktop and foreground phone normally poll every 15s and 25s.
// Presence measures successful sync requests, never the device's power state.
const presenceWindow = 90 * time.Second

func devicePresence(now, seen time.Time, revoked bool) string {
	age := now.Sub(seen)
	switch {
	case revoked:
		return "revoked"
	case seen.IsZero():
		return "unseen"
	case age >= 0 && age < presenceWindow:
		return "online"
	default:
		return "offline"
	}
}

func (a *activity) note(stage, msg string) { a.noteFor("", stage, msg) }
func (a *activity) noteFor(domain, stage, msg string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.events) > 0 && a.events[0]["msg"] == msg && a.events[0]["stage"] == stage && a.events[0]["domain"] == domain {
		return
	}
	a.events = append([]M{{"at": time.Now().UnixMilli(), "stage": stage, "msg": msg, "domain": domain}}, a.events...)
	if len(a.events) > 80 {
		a.events = a.events[:80]
	}
}
func (a *activity) record(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	seen := time.Now()
	a.last = seen.UTC().Format(time.RFC3339)
	if a.devices == nil {
		a.devices = map[string]time.Time{}
	}
	a.devices[id] = seen
}

func (a *activity) clearDevices() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.last = ""
	a.devices = nil
}
func send(w http.ResponseWriter, n int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(n)
	_ = json.NewEncoder(w).Encode(v)
}

var conflictHints = map[string]string{
	"conflict":            "同一条记录已有新版本。请拉取后比对两端修改，勿强制覆盖。",
	"claim_taken":         "已有桌面占用写回。请等原设备确认，勿在另一台电脑重复执行。",
	"order_conflict":      "列表顺序已改变。请拉取最新排序后再调整。",
	"readback_mismatch":   "读回数据与预期不符。请核对原桌面实际落盘结果，勿重复写入。",
	"checkpoint_changed":  "写回进度已更新。请先拉取并核对最新确认版本。",
	"recurrence_taken":    "重复任务已生成下一条。请拉取核实，避免重复创建。",
	"tombstone":           "该记录已经删除。请先拉取，勿以同一标识重新创建。",
	"sequence":            "设备序号不连续。请检查该设备的待上传队列，勿清空本地状态。",
	"id_reused":           "同一请求编号对应不同内容。请核对原始请求与设备状态。",
	"inspect_required":    "上次写回结果待核对。请检查原桌面落盘结果，再确认或恢复。",
	"reservation_expired": "写回预约已过期。请刷新状态并重新预约，勿直接执行写入。",
	"upgrade_bridge":      "多台写回设备需使用支持协议 2 的桌面桥。请先升级客户端。",
	"seed_required":       "空库需要由一台已核对数据的桌面桥先初始化。",
}

func handle(w http.ResponseWriter, a *activity) {
	if e := recover(); e != nil {
		if p, ok := e.(problem); ok {
			if hint := conflictHints[str(p.data["error"])]; p.status == 409 && hint != "" {
				a.note("同步冲突", hint)
			}
			send(w, p.status, p.data)
		} else {
			a.note("存储", "操作失败，请检查卷权限、空间及数据库完整性。")
			send(w, 503, M{"error": "unavailable"})
		}
	}
}
func body(r *http.Request, max int64) []byte {
	data, err := io.ReadAll(io.LimitReader(r.Body, max+1))
	check(err == nil, 400, "invalid")
	check(int64(len(data)) <= max, 413, "too_large")
	return data
}
func decode(data []byte) M {
	var b M
	check(json.Unmarshal(data, &b) == nil && b != nil, 400, "invalid")
	return b
}

var bearer = regexp.MustCompile("^Bearer [a-f0-9]{64}$")

// Match JSON.stringify after parsing, including iOS escaped slashes and
// alternate number spellings. Object member order is significant in v1.
func requestHash(data []byte) string {
	v := jsontext.Value(data)
	check(v.Canonicalize(jsontext.ReorderRawObjects(false)) == nil, 400, "invalid")
	return hash(string(v))
}
func (s store) paired(r *http.Request) (string, string) {
	raw := r.Header.Get("Authorization")
	check(bearer.MatchString(raw), 401, "unauthorized")
	token := raw[7:]
	var id string
	check(s.QueryRow("SELECT id FROM devices WHERE token=?", hash(token)).Scan(&id) == nil, 401, "unauthorized")
	return token, id
}
func (s store) syncHandler(a *activity) http.Handler {
	slots := make(chan struct{}, 3)
	watchers := make(chan struct{}, 32)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer handle(w, a)
		if r.URL.Path == "/health" && r.Method == "GET" {
			s.serveHealth(w)
			return
		}
		check(strings.HasPrefix(r.URL.Path, "/v1/"), 404, "not_found")
		check(r.Method == "POST" && r.Header.Get("Content-Type") == "application/json", 415, "json_required")
		token, id := s.paired(r)
		if r.URL.Path == "/v1/watch" {
			select {
			case watchers <- struct{}{}:
				defer func() { <-watchers }()
			default:
				check(false, 503, "busy")
			}
			s.watch(w, r, a, token, id)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			check(false, 503, "busy")
		}
		limit := int64(36 << 20)
		if r.URL.Path == "/v1/article-asset" || r.URL.Path == "/v1/task-asset" {
			limit = 32 << 10
		}
		if r.URL.Path == "/v1/article-asset/upload" || r.URL.Path == "/v1/task-asset/upload" {
			// JSONEncoder can escape every slash in a base64 string.
			limit = 2*int64(assetEncodedMax) + (32 << 10)
		}
		if r.URL.Path == "/v1/receipts" {
			limit = 2048
		}
		data := body(r, limit)
		if r.URL.Path == "/v1/article-asset" || r.URL.Path == "/v1/article-asset/upload" ||
			r.URL.Path == "/v1/task-asset" || r.URL.Path == "/v1/task-asset/upload" {
			check(jsontext.Value(data).IsValid(), 400, "invalid")
		}
		b := decode(data)
		path := strings.TrimPrefix(r.URL.Path, "/v1/")
		digest := ""
		if path == "push" {
			digest = requestHash(data)
		}
		s.gate.RLock()
		defer s.gate.RUnlock()
		res := s.atomic(func(t tx) M { return t.route(path, token, b, digest) })
		if path == "push" && res["retry"] == false {
			a.published()
		}
		a.record(id)
		if path == "article-asset" || path == "task-asset" {
			w.Header().Set("Content-Type", str(res["mime"]))
			w.Header().Set("Cache-Control", "private, no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			_, _ = w.Write(res["data"].([]byte))
			return
		}
		if path == "receipts" {
			a.addPresence(res)
		}
		send(w, 200, res)
	})
}

func (s store) serveHealth(w http.ResponseWriter) {
	if s.pairValid != nil && !s.pairValid() {
		send(w, http.StatusServiceUnavailable, M{"ok": false})
		return
	}
	must(s.Ping())
	send(w, http.StatusOK, M{"ok": true})
}
