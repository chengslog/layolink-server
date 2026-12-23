package main

import (
	"bytes"
	"encoding/json"
	"math"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf16"
)

type M = map[string]any
type A = []any

func obj(x any) M       { m, _ := x.(M); return m }
func arr(x any) A       { a, _ := x.(A); return a }
func str(x any) string  { s, _ := x.(string); return s }
func num(x any) float64 { n, _ := x.(float64); return n }
func integer(x any) bool {
	n, ok := x.(float64)
	return ok && math.Trunc(n) == n && math.Abs(n) <= 9007199254740991
}
func jslen(s string) int { return len(utf16.Encode([]rune(s))) }
func valid(x any) bool {
	s := str(x)
	return strings.TrimSpace(s) != "" && jslen(s) < 220 && !in(s, "prototype", "constructor", "__proto__")
}
func in(x any, a ...string) bool { return slices.Contains(a, str(x)) }
func or(x, y any) any {
	if x == nil {
		return y
	}
	return x
}
func encode(x any) string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	must(e.Encode(x))
	return strings.TrimSuffix(b.String(), "\n")
}
func parse(s string) M {
	if s == "" {
		return nil
	}
	var m M
	must(json.Unmarshal([]byte(s), &m))
	return m
}
func pair(k, id string) string { return encode(A{k, id}) }

var kinds = []string{"tasks", "projects", "areas", "tags", "stocks", "plans", "entries", "articles"}

func section(p M, k string) M {
	group := "journal"
	if slices.Contains(kinds[:4], k) {
		group = "things"
	}
	return obj(obj(p["snapshot"])[group])
}
func rows(p M, k string) A { a := arr(section(p, k)[k]); require(a != nil); return a }
func indexed(a A) (map[string]M, A) {
	t := map[string]M{}
	ids := A{}
	for _, r := range a {
		x := obj(r)
		id := str(x["id"])
		check(valid(id) && t[id] == nil, 422, "duplicate_or_invalid_id")
		t[id] = x
		ids = append(ids, id)
	}
	return t, ids
}
func ref(t map[string]M, x any) bool { return x == nil || t[str(x)] != nil }
func date(x any) bool                { _, err := time.Parse("2006-01-02", str(x)); return err == nil }
func nonempty(x any) bool            { return strings.TrimSpace(str(x)) != "" }

var currency = regexp.MustCompile("^[A-Z]{3}$")

func validate(p M) {
	s := obj(p["snapshot"])
	require(p["format"] == 1.0 && p["direction"] == "chaoxi-desktop-v1" && p["baseline"] == nil && valid(p["profile"]) && jslen(str(p["profile"])) <= 128 && valid(p["transfer"]) && jslen(str(p["transfer"])) < 199)
	require(s["schema"] == 1.0 && s["complete"] == true && s["source"] == "siyuan-export-v1" && s["zone"] == "Asia/Shanghai" && date(s["day"]) && integer(s["seq"]) && num(s["seq"]) > 0 && obj(obj(s["feeds"])["market"]) != nil)
	tables := map[string]map[string]M{}
	for _, k := range kinds {
		tables[k], _ = indexed(rows(p, k))
	}
	for _, k := range []string{"tasks", "tags"} {
		t := tables[k]
		done := map[string]bool{}
		for start := range t {
			seen := map[string]bool{}
			for id := start; !done[id]; {
				check(t[id] != nil && !seen[id], 422, "parent")
				seen[id] = true
				next := t[id]["parentId"]
				if next == nil {
					break
				}
				id = str(next)
			}
			for id := range seen {
				done[id] = true
			}
		}
	}
	for _, k := range kinds[1:4] {
		for _, x := range tables[k] {
			require(nonempty(x["name"]) && integer(x["order"]))
		}
	}
	headings := map[string]map[string]M{}
	for id, x := range tables["projects"] {
		require(ref(tables["areas"], x["areaId"]) && in(or(x["status"], "active"), "active", "onhold", "completed", "canceled"))
		a := arr(or(x["headings"], A{}))
		require(a != nil)
		headings[id], _ = indexed(a)
		for _, h := range headings[id] {
			require(nonempty(h["title"]) && integer(h["order"]))
		}
	}
	for id, x := range tables["tasks"] {
		tags := arr(or(x["tags"], A{}))
		check(nonempty(x["title"]) && integer(x["order"]) && in(x["status"], "todo", "done", "canceled") && ref(tables["areas"], x["areaId"]) && ref(tables["projects"], x["projectId"]) && ref(headings[str(x["projectId"])], x["headingId"]) && tags != nil && x["reminder"] == nil && (x["repeatRule"] == nil || in(x["repeatRule"], "daily", "weekdays", "weekly", "monthly", "yearly")), 422, "task")
		for _, tag := range tags {
			check(tables["tags"][str(tag)] != nil, 422, "task")
		}
		if src := x["recurrenceSourceId"]; src != nil {
			require(valid(src) && src != id)
		}
	}
	stocks := tables["stocks"]
	for _, x := range stocks {
		require(nonempty(x["name"]) && nonempty(x["market"]) && nonempty(x["code"]) && currency.MatchString(str(x["currency"])) && in(x["status"], "holding", "closed"))
	}
	plans := map[string]bool{}
	for _, x := range tables["plans"] {
		id := str(x["stockId"])
		require(stocks[id] != nil && !plans[id])
		plans[id] = true
	}
	for _, k := range []string{"articles", "entries"} {
		for _, x := range tables[k] {
			_, title := x["title"].(string)
			_, created := x["createdAt"].(string)
			require(ref(stocks, x["stockId"]) && title && created)
			if k == "articles" {
				require(x["type"] == nil)
			} else {
				require(date(x["date"]) && in(x["type"], "buy", "sell", "review", "thought"))
				if in(x["type"], "buy", "sell") {
					require(stocks[str(x["stockId"])] != nil && num(x["quantity"]) > 0 && num(x["price"]) > 0)
				}
			}
		}
	}
	order := arr(or(p["companyOrder"], A{}))
	check(order != nil, 422, "company_order")
	seen := map[string]bool{}
	for _, v := range order {
		id := str(v)
		check(!seen[id] && stocks[id] != nil, 422, "company_order")
		seen[id] = true
	}
}
func projection(k string, x M) M {
	r := M{}
	for f, v := range x {
		r[f] = v
	}
	if in(k, "tasks", "projects", "areas") {
		delete(r, "updated")
		delete(r, "created")
		r["notes"] = or(r["notes"], "")
	}
	switch k {
	case "tasks":
		r["tags"] = or(r["tags"], A{})
		r["priority"] = or(r["priority"], "none")
	case "projects":
		r["headings"] = or(r["headings"], A{})
		r["status"] = or(r["status"], "active")
	case "entries", "articles":
		delete(r, "updatedAt")
	case "stocks":
		delete(r, "createdAt")
	}
	return r
}
func matches(local, target M) bool {
	if local == nil || target == nil || local["direction"] != "chaoxi-desktop-v1" || local["profile"] != target["profile"] {
		return false
	}
	validate(local)
	if !reflect.DeepEqual(or(local["companyOrder"], A{}), or(target["companyOrder"], A{})) {
		return false
	}
	for _, k := range kinds {
		t, _ := indexed(rows(target, k))
		a := rows(local, k)
		if len(t) != len(a) {
			return false
		}
		for _, v := range a {
			x := obj(v)
			if !reflect.DeepEqual(projection(k, x), projection(k, t[str(x["id"])])) {
				return false
			}
		}
	}
	return true
}
func replay(view, event M) M {
	seed := obj(event["seed"])
	if seed != nil {
		view = M{"packet": seed, "versions": M{}}
	}
	p, versions, orders := obj(view["packet"]), obj(view["versions"]), obj(event["orders"])
	for _, k := range kinds {
		t, ids := indexed(rows(p, k))
		if seed != nil {
			for id := range t {
				versions[pair(k, id)] = 1.0
			}
		}
		for _, v := range arr(event["changes"]) {
			c := obj(v)
			if c["kind"] != k {
				continue
			}
			id := str(c["id"])
			if c["value"] == nil {
				delete(t, id)
			} else {
				if t[id] == nil {
					ids = append(ids, id)
				}
				t[id] = obj(c["value"])
			}
			versions[pair(k, id)] = num(c["base"]) + 1
		}
		custom := orders[k] != nil
		if custom {
			ids = arr(orders[k])
			check(len(ids) == len(t), 422, "order")
		}
		list := A{}
		for _, v := range ids {
			id := str(v)
			if t[id] != nil {
				list = append(list, t[id])
				delete(t, id)
			} else {
				check(!custom, 422, "order")
			}
		}
		section(p, k)[k] = list
	}
	if orders["companyOrder"] != nil {
		p["companyOrder"] = orders["companyOrder"]
	}
	obj(p["snapshot"])["seq"] = event["seq"]
	p["transfer"] = event["transfer"]
	if event["received"] != nil {
		p["received"] = event["received"]
	}
	return view
}
