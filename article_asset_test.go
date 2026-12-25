package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/gif"
	"image/jpeg"
	"image/png"
	"net/http/httptest"
	"strings"
	"testing"
)

func assetDevice(s store, id, role string) (string, string) {
	var token, epoch string
	s.atomic(func(q tx) M {
		token = str(q.admin("register", id, role)["token"])
		epoch = hash(q.get("epoch"))
		return nil
	})
	return token, epoch
}

func assetRequest(t *testing.T, s store, token, endpoint string, b M, status int) *httptest.ResponseRecorder {
	t.Helper()
	w := assetResponse(s, token, endpoint, b)
	if w.Code != status {
		t.Fatalf("%s got %d want %d (response length %d)", endpoint, w.Code, status, w.Body.Len())
	}
	return w
}

func assetResponse(s store, token, endpoint string, b M) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/v1/"+endpoint, strings.NewReader(encode(b)))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.syncHandler(&activity{}).ServeHTTP(w, r)
	return w
}

func assetFixture(t *testing.T, s store) (string, string) {
	token, epoch := assetDevice(s, "phone", "editor")
	a := M{"id": "a", "title": "sample", "createdAt": "test", "body": "![alt](assets/sub/a.png \"title\") ![](assets/b.jpg) ![](assets/c.gif) ![](assets/d.webp)"}
	b := M{"id": "b", "title": "sample", "createdAt": "test", "body": "![](assets/sub/a.png)"}
	seed := M{"format": 1, "direction": "chaoxi-desktop-v1", "profile": "sample", "transfer": "seed", "snapshot": M{
		"schema": 1, "complete": true, "source": "siyuan-export-v1", "zone": "Asia/Shanghai", "day": "2026-01-01", "seq": 1,
		"feeds": M{"market": M{}}, "things": M{"areas": A{}, "tags": A{}, "projects": A{}, "tasks": A{}},
		"journal": M{"stocks": A{}, "entries": A{}, "plans": A{}, "articles": A{a, b}},
	}}
	assetRequest(t, s, token, "push", M{"id": "seed", "n": 1, "epoch": epoch, "seed": seed}, 200)
	return token, epoch
}

func assetPNG(size int) []byte {
	var buf bytes.Buffer
	must(png.Encode(&buf, image.NewGray(image.Rect(0, 0, size, size))))
	return buf.Bytes()
}

func TestArticleAsset(t *testing.T) {
	dir := t.TempDir()
	s := newTestStore(t, dir)
	token, epoch := assetFixture(t, s)
	reader, _ := assetDevice(s, "reader", "reader")
	writer, _ := assetDevice(s, "desktop", "writer")
	other := newTestStore(t, t.TempDir())
	foreign, foreignEpoch := assetFixture(t, other)
	const down = "article-asset"
	const up = down + "/upload"
	const path = "assets/sub/a.png"
	b := M{"epoch": epoch, "articleId": "a", "path": path}
	data := assetPNG(2)
	encoded := base64.StdEncoding.EncodeToString(data)
	assetRequest(t, s, reader, down, b, 404)
	b["dataBase64"] = encoded
	assetRequest(t, s, reader, up, b, 403)
	assetRequest(t, s, foreign, up, b, 401)
	b["epoch"] = foreignEpoch
	assetRequest(t, s, token, up, b, 410)
	b["epoch"] = epoch
	for _, p := range []string{"../a.png", "/assets/a.png", "assets/../a.png", "assets/a.svg", "assets//a.jpg", "assets/%2e/a.png", "assets/x\\a.png", "assets/a.jpg?x"} {
		b["path"] = p
		assetRequest(t, s, token, up, b, 422)
	}
	b["path"] = "assets/no.png"
	assetRequest(t, s, token, up, b, 404)
	b["path"] = "assets/b.jpg"
	assetRequest(t, s, token, up, b, 422)
	b["path"] = path
	for _, bad := range []string{"data:image/png;base64," + encoded, encoded + "\n", "YQ", "bm90YW5pbWFnZQ=="} {
		b["dataBase64"] = bad
		assetRequest(t, s, token, up, b, 422)
	}
	b["dataBase64"] = base64.StdEncoding.EncodeToString(make([]byte, assetMax+1))
	assetRequest(t, s, token, up, b, 413)
	b["dataBase64"] = encoded
	before := assetRequest(t, s, token, "init", M{}, 200).Body.String()
	for _, device := range []string{token, writer} {
		if decode(assetRequest(t, s, device, up, b, 200).Body.Bytes())["ok"] != true {
			t.Fatal("upload failed")
		}
	}
	b["dataBase64"] = base64.StdEncoding.EncodeToString(assetPNG(3))
	assetRequest(t, s, token, up, b, 409)
	delete(b, "dataBase64")
	if assetRequest(t, s, token, "init", M{}, 200).Body.String() != before {
		t.Fatal("changed sync view")
	}
	must(s.Close())
	s = newTestStore(t, dir)
	w := assetRequest(t, s, reader, down, b, 200)
	if !bytes.Equal(w.Body.Bytes(), data) || w.Header().Get("Content-Type") != "image/png" {
		t.Fatal("image changed")
	}
	b["articleId"] = "b"
	assetRequest(t, s, token, down, b, 404)
	b["articleId"] = "a"
	b["epoch"] = foreignEpoch
	assetRequest(t, other, foreign, down, b, 404)
	assetRequest(t, s, token, down, b, 410)
	b["epoch"] = epoch
	s.atomic(func(q tx) M { return q.admin("revoke", "desktop", "") })
	assetRequest(t, s, writer, down, b, 401)
	assetRequest(t, s, writer, up, b, 401)
	a := M{"id": "a", "title": "sample", "createdAt": "test", "body": "[link](" + path + ") `![](" + path + ")`", "localImages": A{path}}
	assetRequest(t, s, token, "push", M{"id": "edit", "n": 2, "epoch": epoch, "profile": "sample", "changes": A{M{"kind": "articles", "id": "a", "base": 1, "value": a}}}, 200)
	assetRequest(t, s, token, down, b, 404)
	b["dataBase64"] = encoded
	assetRequest(t, s, token, up, b, 404)
	var count int
	must(s.QueryRow("SELECT count(*) FROM article_assets").Scan(&count))
	if count != 0 {
		t.Fatal("orphan retained")
	}
}

func TestArticleAssetExactLimit(t *testing.T) {
	s := newTestStore(t, t.TempDir())
	token, epoch := assetFixture(t, s)
	// Insert a valid private ancillary PNG chunk before IEND.
	img := assetPNG(2)
	chunk := make([]byte, assetMax-len(img))
	binary.BigEndian.PutUint32(chunk, uint32(len(chunk)-12))
	copy(chunk[4:], "aaAa")
	binary.BigEndian.PutUint32(chunk[len(chunk)-4:], crc32.ChecksumIEEE(chunk[4:len(chunk)-4]))
	data := bytes.Join([][]byte{img[:len(img)-12], chunk, img[len(img)-12:]}, nil)
	b := M{"epoch": epoch, "articleId": "a", "path": "assets/sub/a.png", "dataBase64": base64.StdEncoding.EncodeToString(data)}
	assetRequest(t, s, token, "article-asset/upload", b, 200)
	delete(b, "dataBase64")
	if !bytes.Equal(assetRequest(t, s, token, "article-asset", b, 200).Body.Bytes(), data) {
		t.Fatal("8 MiB image changed")
	}
}

func TestArticleAssetFormats(t *testing.T) {
	s := newTestStore(t, t.TempDir())
	token, epoch := assetFixture(t, s)
	var j, g bytes.Buffer
	img := image.NewGray(image.Rect(0, 0, 2, 2))
	must(jpeg.Encode(&j, img, nil))
	must(gif.Encode(&g, img, nil))
	webp, err := base64.StdEncoding.DecodeString("UklGRhoAAABXRUJQVlA4TA0AAAAvAAAAEAcQERGIiP4HAA==")
	must(err)
	for _, tc := range []struct {
		path, mime string
		data       []byte
	}{{"b.jpg", "image/jpeg", j.Bytes()}, {"c.gif", "image/gif", g.Bytes()}, {"d.webp", "image/webp", webp}} {
		b := M{"epoch": epoch, "articleId": "a", "path": "assets/" + tc.path, "dataBase64": base64.StdEncoding.EncodeToString(tc.data)}
		assetRequest(t, s, token, "article-asset/upload", b, 200)
		delete(b, "dataBase64")
		w := assetRequest(t, s, token, "article-asset", b, 200)
		if !bytes.Equal(w.Body.Bytes(), tc.data) || w.Header().Get("Content-Type") != tc.mime {
			t.Fatal(tc.path)
		}
	}
}

func TestArticleAssetReplace(t *testing.T) {
	dir := t.TempDir()
	s := newTestStore(t, dir)
	_, epoch := assetFixture(t, s)
	pc1, _ := assetDevice(s, "pc1", "writer")
	pc2, _ := assetDevice(s, "pc2", "writer")
	const up = "article-asset/upload"
	request := func(data []byte) M {
		return M{"articleId": "a", "epoch": epoch, "path": "assets/sub/a.png", "dataBase64": base64.StdEncoding.EncodeToString(data)}
	}
	old := assetPNG(2)
	first := request(old)
	for _, bad := range []any{nil, 7, "", strings.Repeat("A", 64), strings.Repeat("0", 63), strings.Repeat("g", 64)} {
		first["previousSha256"] = bad
		assetRequest(t, s, pc1, up, first, 422)
	}
	first["previousSha256"] = strings.Repeat("0", 64)
	assetRequest(t, s, pc1, up, first, 200)
	before := assetRequest(t, s, pc1, "init", M{}, 200).Body.String()

	// Two independent connections race to replace the same confirmed image.
	other := newTestStore(t, dir)
	images := [][]byte{assetPNG(3), assetPNG(4)}
	tokens := []string{pc1, pc2}
	type result struct{ index, status int }
	results := make(chan result, 2)
	start := make(chan struct{})
	replace := func(i int) M {
		b := request(images[i])
		b["previousSha256"] = hash(string(old))
		return b
	}
	for i, db := range []store{s, other} {
		go func() {
			<-start
			results <- result{i, assetResponse(db, tokens[i], up, replace(i)).Code}
		}()
	}
	close(start)
	winner, loser := <-results, <-results
	if loser.status == 200 {
		winner, loser = loser, winner
	}
	if winner.status != 200 || loser.status != 409 {
		t.Fatalf("unexpected results %v %v", winner, loser)
	}
	assetRequest(t, s, tokens[winner.index], up, replace(winner.index), 200)
	stale := request(old)
	assetRequest(t, s, tokens[loser.index], up, stale, 409)
	stale["previousSha256"] = hash(string(old))
	if decode(assetRequest(t, s, tokens[loser.index], up, stale, 409).Body.Bytes())["error"] != "asset_conflict" {
		t.Fatal("wrong conflict")
	}
	delete(stale, "dataBase64")
	assetRequest(t, s, pc1, "article-asset", stale, 422)
	delete(stale, "previousSha256")
	if !bytes.Equal(assetRequest(t, s, pc1, "article-asset", stale, 200).Body.Bytes(), images[winner.index]) {
		t.Fatal("stale upload overwrote winner")
	}
	if assetRequest(t, s, pc1, "init", M{}, 200).Body.String() != before {
		t.Fatal("image replacement changed sync view")
	}
}

func TestArticleAssetRestore(t *testing.T) {
	dir := t.TempDir()
	s := newTestStore(t, dir)
	token, epoch := assetFixture(t, s)
	data := assetPNG(2)
	b := M{"epoch": epoch, "articleId": "a", "path": "assets/sub/a.png", "dataBase64": base64.StdEncoding.EncodeToString(data)}
	assetRequest(t, s, token, "article-asset/upload", b, 200)
	b["previousSha256"] = hash(string(data))
	data = assetPNG(3)
	b["dataBase64"] = base64.StdEncoding.EncodeToString(data)
	assetRequest(t, s, token, "article-asset/upload", b, 200)
	delete(b, "previousSha256")
	delete(b, "dataBase64")
	const pass = "synthetic backup password"
	var snapshot, legacy bytes.Buffer
	s.encryptedSnapshot(dir, pass, &snapshot)
	old := newTestStore(t, t.TempDir())
	assetFixture(t, old)
	_, err := old.Exec("DROP TABLE article_assets")
	must(err)
	old.encryptedSnapshot(dir, pass, &legacy)
	s.restore(dir, pass, &legacy)
	assetRequest(t, s, token, "article-asset", b, 401)
	reader, fresh := assetDevice(s, "legacy", "reader")
	b["epoch"] = fresh
	assetRequest(t, s, reader, "article-asset", b, 404)
	s.restore(dir, pass, &snapshot)
	reader, fresh = assetDevice(s, "restored", "reader")
	b["epoch"] = fresh
	w := assetRequest(t, s, reader, "article-asset", b, 200)
	if !bytes.Equal(w.Body.Bytes(), data) {
		t.Fatal("snapshot lost image")
	}
}

func TestArticleNoteAsset(t *testing.T) {
	dir := t.TempDir()
	s := newTestStore(t, dir)
	editor, epoch := assetDevice(s, "phone", "editor")
	writer, _ := assetDevice(s, "desktop", "writer")
	reader, _ := assetDevice(s, "reader", "reader")

	const bodyPath = "assets/body/b1.png"
	const notePath = "assets/note/n1.png"
	const slashPath = "assets/note/slash.png"
	const fakeLinkPath = "assets/note/link.png"
	const fakeCodePath = "assets/note/code.png"
	const fakeFencePath = "assets/note/fence.png"
	const fakeHTMLPath = "assets/note/html.png"
	const onlyLocalPath = "assets/note/local-only.png"

	a := M{
		"id": "art-note", "title": "带笔记配图文章", "createdAt": "2026-12-25",
		"body": "正文 ![](assets/body/b1.png)",
		"note": "笔记 ![备注图](assets/note/n1.png \"说明\")\n![斜杠](/assets/note/slash.png)\n[link](" + fakeLinkPath + ") `![](" + fakeCodePath + ")`\n```\n![](" + fakeFencePath + ")\n```\n<img src=\"" + fakeHTMLPath + "\">",
		"localImages": A{
			bodyPath, notePath, slashPath,
			fakeLinkPath, fakeCodePath, fakeFencePath, fakeHTMLPath, onlyLocalPath,
		},
	}
	noteOnly := M{
		"id": "art-note-only", "title": "仅笔记配图", "createdAt": "2026-12-25",
		"note": "![仅笔记](assets/note/only.png)",
	}
	seed := M{
		"format": 1, "direction": "chaoxi-desktop-v1", "profile": "sample", "transfer": "seed-note",
		"snapshot": M{
			"schema": 1, "complete": true, "source": "siyuan-export-v1", "zone": "Asia/Shanghai", "day": "2026-12-25", "seq": 1,
			"feeds":   M{"market": M{}},
			"things":  M{"areas": A{}, "tags": A{}, "projects": A{}, "tasks": A{}},
			"journal": M{"stocks": A{}, "entries": A{}, "plans": A{}, "articles": A{a, noteOnly}},
		},
	}
	assetRequest(t, s, editor, "push", M{"id": "seed-note", "n": 1, "epoch": epoch, "seed": seed}, 200)

	const down = "article-asset"
	const up = down + "/upload"
	bodyData := assetPNG(2)
	noteData1 := assetPNG(3)
	noteData2 := assetPNG(4)
	slashData := assetPNG(5)
	onlyData := assetPNG(6)

	// Non-image constructs in article.note and standalone localImages must not authorize upload or download.
	for _, disallowed := range []string{fakeLinkPath, fakeCodePath, fakeFencePath, fakeHTMLPath, onlyLocalPath} {
		assetRequest(t, s, writer, up, M{
			"epoch": epoch, "articleId": "art-note", "path": disallowed,
			"dataBase64": base64.StdEncoding.EncodeToString(noteData1),
		}, 404)
		assetRequest(t, s, reader, down, M{"epoch": epoch, "articleId": "art-note", "path": disallowed}, 404)
	}

	// Upload images referenced by article.body, article.note (plain and leading-slash), and note-only article.
	before := assetRequest(t, s, editor, "init", M{}, 200).Body.String()
	for _, tc := range []struct {
		id, path string
		data     []byte
	}{
		{"art-note", bodyPath, bodyData},
		{"art-note", notePath, noteData1},
		{"art-note", slashPath, slashData},
		{"art-note-only", "assets/note/only.png", onlyData},
	} {
		assetRequest(t, s, writer, up, M{
			"epoch": epoch, "articleId": tc.id, "path": tc.path,
			"dataBase64": base64.StdEncoding.EncodeToString(tc.data),
		}, 200)
		w := assetRequest(t, s, reader, down, M{"epoch": epoch, "articleId": tc.id, "path": tc.path}, 200)
		if !bytes.Equal(w.Body.Bytes(), tc.data) ||
			w.Header().Get("Content-Type") != "image/png" ||
			w.Header().Get("Cache-Control") != "private, no-store" ||
			w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("download mismatch for %s %s", tc.id, tc.path)
		}
	}
	if assetRequest(t, s, editor, "init", M{}, 200).Body.String() != before {
		t.Fatal("article.note image upload changed sync view")
	}

	// Replace article.note image with previousSha256 protection.
	assetRequest(t, s, writer, up, M{
		"epoch": epoch, "articleId": "art-note", "path": notePath,
		"dataBase64": base64.StdEncoding.EncodeToString(noteData2),
	}, 409)
	assetRequest(t, s, writer, up, M{
		"epoch": epoch, "articleId": "art-note", "path": notePath,
		"dataBase64":     base64.StdEncoding.EncodeToString(noteData2),
		"previousSha256": hash(string(noteData1)),
	}, 200)

	// Encrypted backup and restore preserves both article.body and article.note images,
	// while legacy snapshot without article_assets clears them.
	const pass = "synthetic note backup password"
	var snapshot, legacy bytes.Buffer
	s.encryptedSnapshot(dir, pass, &snapshot)
	old := newTestStore(t, t.TempDir())
	oldTok, oldEpoch := assetDevice(old, "old", "editor")
	assetRequest(t, old, oldTok, "push", M{"id": "seed-note", "n": 1, "epoch": oldEpoch, "seed": seed}, 200)
	_, err := old.Exec("DROP TABLE article_assets")
	must(err)
	old.encryptedSnapshot(dir, pass, &legacy)

	s.restore(dir, pass, &legacy)
	restoredReader, freshEpoch := assetDevice(s, "legacy-reader", "reader")
	assetRequest(t, s, restoredReader, down, M{"epoch": freshEpoch, "articleId": "art-note", "path": notePath}, 404)
	assetRequest(t, s, restoredReader, down, M{"epoch": freshEpoch, "articleId": "art-note-only", "path": "assets/note/only.png"}, 404)

	s.restore(dir, pass, &snapshot)
	restoredEditor, freshEpoch := assetDevice(s, "restored-editor", "editor")
	for _, tc := range []struct {
		id, path string
		data     []byte
	}{
		{"art-note", bodyPath, bodyData},
		{"art-note", notePath, noteData2},
		{"art-note", slashPath, slashData},
		{"art-note-only", "assets/note/only.png", onlyData},
	} {
		w := assetRequest(t, s, restoredEditor, down, M{"epoch": freshEpoch, "articleId": tc.id, "path": tc.path}, 200)
		if !bytes.Equal(w.Body.Bytes(), tc.data) {
			t.Fatalf("snapshot lost %s %s", tc.id, tc.path)
		}
	}

	// Updating article.body while keeping article.note retains note images; removing note reference prunes only removed image.
	keepNote := M{
		"id": "art-note", "title": "带笔记配图文章", "createdAt": "2026-12-25",
		"body": "正文已改 ![](assets/body/b1.png)",
		"note": "笔记 ![备注图](assets/note/n1.png)\n![斜杠](/assets/note/slash.png)",
	}
	assetRequest(t, s, restoredEditor, "push", M{
		"id": "edit-body-keep-note", "n": 1, "epoch": freshEpoch, "profile": "sample",
		"changes": A{M{"kind": "articles", "id": "art-note", "base": 1, "value": keepNote}},
	}, 200)
	if !bytes.Equal(assetRequest(t, s, restoredEditor, down, M{"epoch": freshEpoch, "articleId": "art-note", "path": notePath}, 200).Body.Bytes(), noteData2) {
		t.Fatal("editing body pruned note image")
	}

	dropOneNoteImg := M{
		"id": "art-note", "title": "带笔记配图文章", "createdAt": "2026-12-25",
		"body":        "正文已改 ![](assets/body/b1.png)",
		"note":        "[link](" + notePath + ") `![](" + notePath + ")`\n![斜杠](/assets/note/slash.png)",
		"localImages": A{bodyPath, notePath, slashPath},
	}
	assetRequest(t, s, restoredEditor, "push", M{
		"id": "prune-note-image", "n": 2, "epoch": freshEpoch, "profile": "sample",
		"changes": A{
			M{"kind": "articles", "id": "art-note", "base": 2, "value": dropOneNoteImg},
			M{"kind": "articles", "id": "art-note-only", "base": 1, "value": M{"id": "art-note-only", "title": "仅笔记配图", "createdAt": "2026-12-25", "note": ""}},
		},
	}, 200)
	assetRequest(t, s, restoredEditor, down, M{"epoch": freshEpoch, "articleId": "art-note", "path": notePath}, 404)
	assetRequest(t, s, restoredEditor, up, M{
		"epoch": freshEpoch, "articleId": "art-note", "path": notePath,
		"dataBase64": base64.StdEncoding.EncodeToString(noteData2),
	}, 404)
	assetRequest(t, s, restoredEditor, down, M{"epoch": freshEpoch, "articleId": "art-note-only", "path": "assets/note/only.png"}, 404)
	if !bytes.Equal(assetRequest(t, s, restoredEditor, down, M{"epoch": freshEpoch, "articleId": "art-note", "path": bodyPath}, 200).Body.Bytes(), bodyData) {
		t.Fatal("body image unexpectedly pruned")
	}
	if !bytes.Equal(assetRequest(t, s, restoredEditor, down, M{"epoch": freshEpoch, "articleId": "art-note", "path": slashPath}, 200).Body.Bytes(), slashData) {
		t.Fatal("remaining note image unexpectedly pruned")
	}
	var count int
	must(s.QueryRow("SELECT count(*) FROM article_assets").Scan(&count))
	if count != 2 {
		t.Fatalf("expected 2 remaining article assets, got %d", count)
	}
}
