package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"net/http/httptest"
	"strings"
	"testing"
)

func taskAssetFixture(t *testing.T, s store) (string, string) {
	t.Helper()
	token, epoch := assetDevice(s, "phone", "editor")
	t1 := M{
		"id": "t-1", "title": "带图待办", "status": "todo", "order": 0,
		"notes": "请查看截图\n\n![截图](assets/siyuan-things/orca-5134.png \"说明\")\n![](assets/b.jpg)\n![](assets/c.gif)\n![](assets/d.webp)\n![斜杠](/assets/siyuan-things/slash.png)",
	}
	t2 := M{
		"id": "t-2", "title": "另一个待办", "status": "todo", "order": 1,
		"notes": "![](assets/siyuan-things/orca-5134.png)",
	}
	t3 := M{
		"id": "t-3", "title": "待删除待办", "status": "todo", "order": 2,
		"notes": "![](assets/siyuan-things/delete-me.png)",
	}
	a1 := M{
		"id": "art-1", "title": "收藏文章", "createdAt": "2026-12-25",
		"body": "正文\n\n![配图](assets/demo.jpg)",
	}
	seed := M{
		"format": 1, "direction": "chaoxi-desktop-v1", "profile": "sample", "transfer": "seed",
		"snapshot": M{
			"schema": 1, "complete": true, "source": "siyuan-export-v1", "zone": "Asia/Shanghai", "day": "2026-12-25", "seq": 1,
			"feeds":   M{"market": M{}},
			"things":  M{"areas": A{}, "tags": A{}, "projects": A{}, "tasks": A{t1, t2, t3}},
			"journal": M{"stocks": A{}, "entries": A{}, "plans": A{}, "articles": A{a1}},
		},
	}
	assetRequest(t, s, token, "push", M{"id": "seed", "n": 1, "epoch": epoch, "seed": seed}, 200)
	return token, epoch
}

func distinctPNG(seed byte) []byte {
	img := image.NewRGBA(image.Rect(0, 0, 4, 4))
	img.SetRGBA(0, 0, color.RGBA{R: seed, G: seed ^ 0x55, B: seed + 17, A: 255})
	var buf bytes.Buffer
	must(png.Encode(&buf, img))
	return buf.Bytes()
}

func rawAssetRequest(s store, method, endpoint, auth, contentType, rawBody string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "/v1/"+endpoint, strings.NewReader(rawBody))
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	w := httptest.NewRecorder()
	s.syncHandler(&activity{}).ServeHTTP(w, r)
	return w
}

func TestTaskAsset(t *testing.T) {
	dir := t.TempDir()
	s := newTestStore(t, dir)
	token, epoch := taskAssetFixture(t, s)
	reader, _ := assetDevice(s, "reader", "reader")
	writer, _ := assetDevice(s, "desktop", "writer")
	other := newTestStore(t, t.TempDir())
	foreign, foreignEpoch := taskAssetFixture(t, other)

	const down = "task-asset"
	const up = down + "/upload"
	const path = "assets/siyuan-things/orca-5134.png"

	b := M{"epoch": epoch, "taskId": "t-1", "path": path}
	data := assetPNG(2)
	encoded := base64.StdEncoding.EncodeToString(data)

	// Missing blob returns 404 even when task and markdown reference exist.
	assetRequest(t, s, reader, down, b, 404)

	// Auth, method, header, JSON, role, and epoch checks.
	if w := rawAssetRequest(s, "GET", down, "Bearer "+token, "application/json", encode(b)); w.Code != 415 {
		t.Fatalf("GET got %d want 415", w.Code)
	}
	if w := rawAssetRequest(s, "POST", down, "Bearer "+token, "text/plain", encode(b)); w.Code != 415 {
		t.Fatalf("wrong content-type got %d want 415", w.Code)
	}
	if w := rawAssetRequest(s, "POST", down, "", "application/json", encode(b)); w.Code != 401 {
		t.Fatalf("missing auth got %d want 401", w.Code)
	}
	if w := rawAssetRequest(s, "POST", down, "Bearer not-a-hex-token", "application/json", encode(b)); w.Code != 401 {
		t.Fatalf("bad bearer got %d want 401", w.Code)
	}
	if w := rawAssetRequest(s, "POST", down, "Bearer "+token, "application/json", "{invalid"); w.Code != 400 {
		t.Fatalf("invalid json got %d want 400", w.Code)
	}

	b["dataBase64"] = encoded
	assetRequest(t, s, reader, up, b, 403)
	assetRequest(t, s, foreign, up, b, 401)
	b["epoch"] = foreignEpoch
	assetRequest(t, s, token, up, b, 410)
	b["epoch"] = epoch

	// Wrong ID field or unexpected extra fields rejected with 422.
	assetRequest(t, s, token, up, M{"epoch": epoch, "articleId": "t-1", "path": path, "dataBase64": encoded}, 422)
	assetRequest(t, s, token, up, M{"epoch": epoch, "taskId": "t-1", "path": path, "dataBase64": encoded, "extra": 1}, 422)

	// Path traversal, absolute paths, bad chars, unsupported extension, and oversized path rejected with 422.
	for _, p := range []string{
		"../a.png",
		"/assets/a.png",
		"/assets/siyuan-things/orca-5134.png",
		"assets/../a.png",
		"assets/siyuan-things/../../etc/passwd.png",
		"assets/./a.png",
		"assets//a.png",
		"assets/a.png/",
		"assets/x\\a.png",
		"assets/%2e%2e/a.png",
		"assets/a.jpg?x=1",
		"assets/a.jpg#frag",
		"assets/a b.png",
		"assets/a\x00.png",
		"C:/assets/a.png",
		"https://evil.invalid/a.png",
		"assets/a.svg",
		"assets/" + strings.Repeat("a", 2045) + ".png",
	} {
		b["path"] = p
		assetRequest(t, s, token, up, b, 422)
	}

	// Unreferenced path or missing task returns 404.
	b["path"] = "assets/siyuan-things/not-referenced.png"
	assetRequest(t, s, token, up, b, 404)
	b["path"] = path
	b["taskId"] = "missing-task"
	assetRequest(t, s, token, up, b, 404)
	b["taskId"] = "t-1"

	// Extension / magic mismatch and malformed payloads rejected with 422; oversized rejected with 413.
	b["path"] = "assets/b.jpg"
	assetRequest(t, s, token, up, b, 422)
	b["path"] = path
	truncatedPNG := data[:len(data)-4]
	for _, bad := range []string{
		"",
		"data:image/png;base64," + encoded,
		encoded + "\n",
		"YQ",
		"bm90YW5pbWFnZQ==",
		base64.StdEncoding.EncodeToString(truncatedPNG),
	} {
		b["dataBase64"] = bad
		assetRequest(t, s, token, up, b, 422)
	}
	b["dataBase64"] = base64.StdEncoding.EncodeToString(make([]byte, assetMax+1))
	assetRequest(t, s, token, up, b, 413)

	// Upload succeeds for editor and is idempotent for writer with identical bytes; sync view/rev unchanged.
	b["dataBase64"] = encoded
	before := assetRequest(t, s, token, "init", M{}, 200).Body.String()
	for _, device := range []string{token, writer} {
		if decode(assetRequest(t, s, device, up, b, 200).Body.Bytes())["ok"] != true {
			t.Fatal("upload failed")
		}
	}

	// Leading-slash Markdown reference (/assets/siyuan-things/slash.png) authorizes normalized path assets/siyuan-things/slash.png.
	slashPath := "assets/siyuan-things/slash.png"
	slashData := distinctPNG(9)
	assetRequest(t, s, writer, up, M{
		"epoch": epoch, "taskId": "t-1", "path": slashPath,
		"dataBase64": base64.StdEncoding.EncodeToString(slashData),
	}, 200)
	sw := assetRequest(t, s, reader, down, M{"epoch": epoch, "taskId": "t-1", "path": slashPath}, 200)
	if !bytes.Equal(sw.Body.Bytes(), slashData) || sw.Header().Get("Content-Type") != "image/png" {
		t.Fatal("slash-normalized markdown image mismatch")
	}

	// Replacing with different bytes without previousSha256 conflicts with 409 asset_conflict.
	b["dataBase64"] = base64.StdEncoding.EncodeToString(assetPNG(3))
	if decode(assetRequest(t, s, token, up, b, 409).Body.Bytes())["error"] != "asset_conflict" {
		t.Fatal("expected asset_conflict")
	}
	delete(b, "dataBase64")
	if assetRequest(t, s, token, "init", M{}, 200).Body.String() != before {
		t.Fatal("task asset upload changed sync view")
	}

	// Persistence across reopen and response headers.
	must(s.Close())
	s = newTestStore(t, dir)
	w := assetRequest(t, s, reader, down, b, 200)
	if !bytes.Equal(w.Body.Bytes(), data) ||
		w.Header().Get("Content-Type") != "image/png" ||
		w.Header().Get("Cache-Control") != "private, no-store" ||
		w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("downloaded image or headers mismatch")
	}

	// Task isolation: t-2 references same path, but has no uploaded blob yet.
	b["taskId"] = "t-2"
	assetRequest(t, s, token, down, b, 404)
	b["taskId"] = "t-1"

	// Cross-store and stale-epoch isolation.
	b["epoch"] = foreignEpoch
	assetRequest(t, other, foreign, down, b, 404)
	assetRequest(t, s, token, down, b, 410)
	b["epoch"] = epoch

	// Revoked device denied on both download and upload.
	s.atomic(func(q tx) M { return q.admin("revoke", "desktop", "") })
	assetRequest(t, s, writer, down, b, 401)
	b["dataBase64"] = encoded
	assetRequest(t, s, writer, up, b, 401)
	delete(b, "dataBase64")

	// Upload asset for t-3, then delete t-3 and edit t-1 to remove image references -> all orphans pruned.
	assetRequest(t, s, token, up, M{
		"epoch": epoch, "taskId": "t-3", "path": "assets/siyuan-things/delete-me.png",
		"dataBase64": encoded,
	}, 200)
	editedT1 := M{
		"id": "t-1", "title": "带图待办", "status": "todo", "order": 0,
		"notes": "[link](" + path + ") `![](" + path + ")`\n```\n![](" + slashPath + ")\n```\n<img src=\"" + path + "\">",
	}
	assetRequest(t, s, token, "push", M{
		"id": "prune-tasks", "n": 2, "epoch": epoch, "profile": "sample",
		"changes": A{
			M{"kind": "tasks", "id": "t-1", "base": 1, "value": editedT1},
			M{"kind": "tasks", "id": "t-3", "base": 1, "value": nil},
		},
	}, 200)
	assetRequest(t, s, token, down, b, 404)
	assetRequest(t, s, token, down, M{"epoch": epoch, "taskId": "t-1", "path": slashPath}, 404)
	assetRequest(t, s, token, down, M{"epoch": epoch, "taskId": "t-3", "path": "assets/siyuan-things/delete-me.png"}, 404)
	b["dataBase64"] = encoded
	assetRequest(t, s, token, up, b, 404)
	var count int
	must(s.QueryRow("SELECT count(*) FROM task_assets").Scan(&count))
	if count != 0 {
		t.Fatalf("orphan task assets retained: %d", count)
	}
}

func TestTaskAssetExactLimit(t *testing.T) {
	s := newTestStore(t, t.TempDir())
	token, epoch := taskAssetFixture(t, s)
	img := assetPNG(2)
	chunk := make([]byte, assetMax-len(img))
	binary.BigEndian.PutUint32(chunk, uint32(len(chunk)-12))
	copy(chunk[4:], "aaAa")
	binary.BigEndian.PutUint32(chunk[len(chunk)-4:], crc32.ChecksumIEEE(chunk[4:len(chunk)-4]))
	data := bytes.Join([][]byte{img[:len(img)-12], chunk, img[len(img)-12:]}, nil)
	b := M{"epoch": epoch, "taskId": "t-1", "path": "assets/siyuan-things/orca-5134.png", "dataBase64": base64.StdEncoding.EncodeToString(data)}
	assetRequest(t, s, token, "task-asset/upload", b, 200)
	delete(b, "dataBase64")
	if !bytes.Equal(assetRequest(t, s, token, "task-asset", b, 200).Body.Bytes(), data) {
		t.Fatal("8 MiB task image changed")
	}
}

func TestTaskAssetFormats(t *testing.T) {
	s := newTestStore(t, t.TempDir())
	token, epoch := taskAssetFixture(t, s)
	var j, g bytes.Buffer
	img := image.NewGray(image.Rect(0, 0, 2, 2))
	must(jpeg.Encode(&j, img, nil))
	must(gif.Encode(&g, img, nil))
	webp, err := base64.StdEncoding.DecodeString("UklGRhoAAABXRUJQVlA4TA0AAAAvAAAAEAcQERGIiP4HAA==")
	must(err)

	// Truncated container bytes for each format must be rejected.
	badWebp := append([]byte(nil), webp...)
	binary.LittleEndian.PutUint32(badWebp[4:8], uint32(len(badWebp)))
	for _, tc := range []struct {
		path string
		data []byte
	}{
		{"assets/b.jpg", j.Bytes()[:len(j.Bytes())-2]},
		{"assets/c.gif", g.Bytes()[:len(g.Bytes())-1]},
		{"assets/d.webp", badWebp},
	} {
		assetRequest(t, s, token, "task-asset/upload", M{
			"epoch": epoch, "taskId": "t-1", "path": tc.path,
			"dataBase64": base64.StdEncoding.EncodeToString(tc.data),
		}, 422)
	}

	for _, tc := range []struct {
		path, mime string
		data       []byte
	}{
		{"assets/b.jpg", "image/jpeg", j.Bytes()},
		{"assets/c.gif", "image/gif", g.Bytes()},
		{"assets/d.webp", "image/webp", webp},
	} {
		b := M{"epoch": epoch, "taskId": "t-1", "path": tc.path, "dataBase64": base64.StdEncoding.EncodeToString(tc.data)}
		assetRequest(t, s, token, "task-asset/upload", b, 200)
		delete(b, "dataBase64")
		w := assetRequest(t, s, token, "task-asset", b, 200)
		if !bytes.Equal(w.Body.Bytes(), tc.data) || w.Header().Get("Content-Type") != tc.mime {
			t.Fatalf("%s mismatch", tc.path)
		}
	}
}

func TestTaskAssetReplaceStress(t *testing.T) {
	dir := t.TempDir()
	s := newTestStore(t, dir)
	_, epoch := taskAssetFixture(t, s)
	pc1, _ := assetDevice(s, "pc1", "writer")
	pc2, _ := assetDevice(s, "pc2", "writer")
	other := newTestStore(t, dir)
	const down = "task-asset"
	const up = down + "/upload"
	const path = "assets/siyuan-things/orca-5134.png"

	makeReq := func(data []byte, prev string) M {
		m := M{"epoch": epoch, "taskId": "t-1", "path": path, "dataBase64": base64.StdEncoding.EncodeToString(data)}
		if prev != "" {
			m["previousSha256"] = prev
		}
		return m
	}

	current := distinctPNG(0)
	first := makeReq(current, "")
	for _, bad := range []any{nil, 7, "", strings.Repeat("A", 64), strings.Repeat("0", 63), strings.Repeat("g", 64)} {
		first["previousSha256"] = bad
		assetRequest(t, s, pc1, up, first, 422)
	}
	first["previousSha256"] = strings.Repeat("0", 64)
	assetRequest(t, s, pc1, up, first, 200)
	before := assetRequest(t, s, pc1, "init", M{}, 200).Body.String()

	tokens := []string{pc1, pc2}
	stores := []store{s, other}
	type raceResult struct {
		index  int
		status int
		body   []byte
	}

	for round := 1; round <= 50; round++ {
		prevHash := hash(string(current))
		candidates := [][]byte{
			distinctPNG(byte(round*2 + 1)),
			distinctPNG(byte(round*2 + 2)),
		}
		results := make(chan raceResult, 2)
		start := make(chan struct{})
		for i := 0; i < 2; i++ {
			i := i
			req := makeReq(candidates[i], prevHash)
			go func() {
				<-start
				w := assetResponse(stores[i], tokens[i], up, req)
				results <- raceResult{index: i, status: w.Code, body: w.Body.Bytes()}
			}()
		}
		close(start)
		r1, r2 := <-results, <-results
		winner, loser := r1, r2
		if loser.status == 200 {
			winner, loser = loser, winner
		}
		if winner.status != 200 || loser.status != 409 {
			t.Fatalf("round %d unexpected race statuses: winner=%d loser=%d", round, winner.status, loser.status)
		}
		if decode(loser.body)["error"] != "asset_conflict" {
			t.Fatalf("round %d wrong conflict error: %s", round, string(loser.body))
		}
		// Lost-response retry by winner with stale previousSha256 remains idempotent (200).
		assetRequest(t, s, tokens[winner.index], up, makeReq(candidates[winner.index], prevHash), 200)
		// Stale retry by loser or missing previousSha256 is rejected with 409 asset_conflict.
		assetRequest(t, s, tokens[loser.index], up, makeReq(candidates[loser.index], prevHash), 409)
		assetRequest(t, s, tokens[loser.index], up, makeReq(current, ""), 409)

		w := assetRequest(t, s, pc1, down, M{"epoch": epoch, "taskId": "t-1", "path": path}, 200)
		if !bytes.Equal(w.Body.Bytes(), candidates[winner.index]) {
			t.Fatalf("round %d stored bytes do not match winner", round)
		}
		current = candidates[winner.index]
	}

	// Download with unexpected previousSha256 rejected with 422.
	assetRequest(t, s, pc1, down, M{"epoch": epoch, "taskId": "t-1", "path": path, "previousSha256": hash(string(current))}, 422)
	if assetRequest(t, s, pc1, "init", M{}, 200).Body.String() != before {
		t.Fatal("50 concurrent replacements changed sync view")
	}
}

func TestAssetIOSContract(t *testing.T) {
	s := newTestStore(t, t.TempDir())
	editor, epoch := taskAssetFixture(t, s)
	writer, _ := assetDevice(s, "desktop", "writer")

	var jpg bytes.Buffer
	must(jpeg.Encode(&jpg, image.NewGray(image.Rect(0, 0, 3, 3)), nil))
	jpgBytes := jpg.Bytes()
	jpgB64 := base64.StdEncoding.EncodeToString(jpgBytes)

	pngBytes := distinctPNG(42)
	pngB64 := base64.StdEncoding.EncodeToString(pngBytes)

	// Desktop uploads using exact JSON field names.
	artUpRaw := fmt.Sprintf(`{"articleId":"art-1","dataBase64":%q,"epoch":%q,"path":"assets/demo.jpg"}`, jpgB64, epoch)
	if w := rawAssetRequest(s, "POST", "article-asset/upload", "Bearer "+writer, "application/json", artUpRaw); w.Code != 200 || decode(w.Body.Bytes())["ok"] != true {
		t.Fatalf("article upload contract failed: %d %s", w.Code, w.Body.String())
	}
	taskUpRaw := fmt.Sprintf(`{"dataBase64":%q,"epoch":%q,"path":"assets/siyuan-things/orca-5134.png","taskId":"t-1"}`, pngB64, epoch)
	if w := rawAssetRequest(s, "POST", "task-asset/upload", "Bearer "+writer, "application/json", taskUpRaw); w.Code != 200 || decode(w.Body.Bytes())["ok"] != true {
		t.Fatalf("task upload contract failed: %d %s", w.Code, w.Body.String())
	}

	// iOS LinkAPI.json produces sorted-key JSON with unescaped slashes:
	// ArticleAsset: {"articleId":"art-1","epoch":"E","path":"assets/demo.jpg"}
	// TaskAsset:    {"epoch":"E","path":"assets/siyuan-things/orca-5134.png","taskId":"t-1"}
	iosArtReq := fmt.Sprintf(`{"articleId":"art-1","epoch":%q,"path":"assets/demo.jpg"}`, epoch)
	wArt := rawAssetRequest(s, "POST", "article-asset", "Bearer "+editor, "application/json", iosArtReq)
	if wArt.Code != 200 || !bytes.Equal(wArt.Body.Bytes(), jpgBytes) ||
		wArt.Header().Get("Content-Type") != "image/jpeg" ||
		wArt.Header().Get("Cache-Control") != "private, no-store" ||
		wArt.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("iOS article-asset contract failed: %d ct=%q len=%d", wArt.Code, wArt.Header().Get("Content-Type"), wArt.Body.Len())
	}

	iosTaskReq := fmt.Sprintf(`{"epoch":%q,"path":"assets/siyuan-things/orca-5134.png","taskId":"t-1"}`, epoch)
	wTask := rawAssetRequest(s, "POST", "task-asset", "Bearer "+editor, "application/json", iosTaskReq)
	if wTask.Code != 200 || !bytes.Equal(wTask.Body.Bytes(), pngBytes) ||
		wTask.Header().Get("Content-Type") != "image/png" ||
		wTask.Header().Get("Cache-Control") != "private, no-store" ||
		wTask.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("iOS task-asset contract failed: %d ct=%q len=%d", wTask.Code, wTask.Header().Get("Content-Type"), wTask.Body.Len())
	}
}

func TestMediaAssetsBackupRestore(t *testing.T) {
	dir := t.TempDir()
	s := newTestStore(t, dir)
	token, epoch := taskAssetFixture(t, s)

	var jpg1, jpg2 bytes.Buffer
	must(jpeg.Encode(&jpg1, image.NewGray(image.Rect(0, 0, 2, 2)), nil))
	must(jpeg.Encode(&jpg2, image.NewGray(image.Rect(0, 0, 4, 4)), nil))
	artData1, artData2 := jpg1.Bytes(), jpg2.Bytes()
	taskData1, taskData2 := distinctPNG(10), distinctPNG(20)

	// Upload and replace both article and task images so latest blobs are verified.
	artReq := M{"epoch": epoch, "articleId": "art-1", "path": "assets/demo.jpg", "dataBase64": base64.StdEncoding.EncodeToString(artData1)}
	assetRequest(t, s, token, "article-asset/upload", artReq, 200)
	artReq["previousSha256"] = hash(string(artData1))
	artReq["dataBase64"] = base64.StdEncoding.EncodeToString(artData2)
	assetRequest(t, s, token, "article-asset/upload", artReq, 200)
	delete(artReq, "previousSha256")
	delete(artReq, "dataBase64")

	taskReq := M{"epoch": epoch, "taskId": "t-1", "path": "assets/siyuan-things/orca-5134.png", "dataBase64": base64.StdEncoding.EncodeToString(taskData1)}
	assetRequest(t, s, token, "task-asset/upload", taskReq, 200)
	taskReq["previousSha256"] = hash(string(taskData1))
	taskReq["dataBase64"] = base64.StdEncoding.EncodeToString(taskData2)
	assetRequest(t, s, token, "task-asset/upload", taskReq, 200)
	delete(taskReq, "previousSha256")
	delete(taskReq, "dataBase64")

	const pass = "synthetic backup password"
	var fullSnapshot, legacyNoAssets, legacyArticleOnly bytes.Buffer
	s.encryptedSnapshot(dir, pass, &fullSnapshot)

	// Legacy snapshot 1: neither article_assets nor task_assets exists.
	old1 := newTestStore(t, t.TempDir())
	taskAssetFixture(t, old1)
	_, err := old1.Exec("DROP TABLE article_assets; DROP TABLE task_assets")
	must(err)
	old1.encryptedSnapshot(dir, pass, &legacyNoAssets)

	// Legacy snapshot 2: article_assets exists, but task_assets does not.
	old2 := newTestStore(t, t.TempDir())
	old2Tok, old2Epoch := taskAssetFixture(t, old2)
	assetRequest(t, old2, old2Tok, "article-asset/upload", M{
		"epoch": old2Epoch, "articleId": "art-1", "path": "assets/demo.jpg",
		"dataBase64": base64.StdEncoding.EncodeToString(artData1),
	}, 200)
	_, err = old2.Exec("DROP TABLE task_assets")
	must(err)
	old2.encryptedSnapshot(dir, pass, &legacyArticleOnly)

	// Restore legacyNoAssets: old token invalidated, neither article nor task blobs leaked.
	s.restore(dir, pass, &legacyNoAssets)
	assetRequest(t, s, token, "task-asset", taskReq, 401)
	reader, fresh := assetDevice(s, "legacy1", "reader")
	artReq["epoch"] = fresh
	taskReq["epoch"] = fresh
	assetRequest(t, s, reader, "article-asset", artReq, 404)
	assetRequest(t, s, reader, "task-asset", taskReq, 404)

	// Restore fullSnapshot first, then restore legacyArticleOnly to verify outgoing task_assets are cleared while article_assets restore.
	s.restore(dir, pass, bytes.NewReader(fullSnapshot.Bytes()))
	s.restore(dir, pass, &legacyArticleOnly)
	reader, fresh = assetDevice(s, "legacy2", "reader")
	artReq["epoch"] = fresh
	taskReq["epoch"] = fresh
	wArtLegacy := assetRequest(t, s, reader, "article-asset", artReq, 200)
	if !bytes.Equal(wArtLegacy.Body.Bytes(), artData1) {
		t.Fatal("legacy article-only snapshot lost article image")
	}
	assetRequest(t, s, reader, "task-asset", taskReq, 404)

	// Restore fullSnapshot: both replaced article and task images are completely restored.
	s.restore(dir, pass, bytes.NewReader(fullSnapshot.Bytes()))
	reader, fresh = assetDevice(s, "restored", "reader")
	artReq["epoch"] = fresh
	taskReq["epoch"] = fresh
	wArt := assetRequest(t, s, reader, "article-asset", artReq, 200)
	if !bytes.Equal(wArt.Body.Bytes(), artData2) || wArt.Header().Get("Content-Type") != "image/jpeg" {
		t.Fatal("full snapshot lost article image")
	}
	wTask := assetRequest(t, s, reader, "task-asset", taskReq, 200)
	if !bytes.Equal(wTask.Body.Bytes(), taskData2) || wTask.Header().Get("Content-Type") != "image/png" {
		t.Fatal("full snapshot lost task image")
	}
}
