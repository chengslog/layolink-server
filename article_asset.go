package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"path"
	"regexp"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/text"
	_ "golang.org/x/image/webp"
)

const assetMax = 8 << 20
const assetEncodedMax = (assetMax + 2) / 3 * 4

var assetSHA256 = regexp.MustCompile("^[0-9a-f]{64}$")

func assetFormat(p string) string {
	if !strings.HasPrefix(p, "assets/") || path.Clean(p) != p || jslen(p) > 2048 ||
		strings.ContainsAny(p, "\\%?#&:<>\"'") || strings.IndexFunc(p, func(r rune) bool { return r <= 32 || r == 127 }) >= 0 {
		return ""
	}
	switch ext := strings.ToLower(path.Ext(p)); ext {
	case ".jpg", ".jpeg":
		return "jpeg"
	case ".gif", ".png", ".webp":
		return ext[1:]
	}
	return ""
}

// Only Markdown image nodes grant access. Plain links, code, HTML and stale
// localImages metadata cannot authorize a blob.
var articleMarkdown = goldmark.New(goldmark.WithExtensions(extension.GFM))

func articleImages(body string) map[string]bool {
	refs := map[string]bool{}
	root := articleMarkdown.Parser().Parse(text.NewReader([]byte(body)))
	_ = ast.Walk(root, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if img, ok := n.(*ast.Image); entering && ok {
			refs[string(img.Destination)] = true
			return ast.WalkSkipChildren, nil
		}
		return ast.WalkContinue, nil
	})
	return refs
}

func (t tx) pruneArticleAssets(changes A) {
	for _, raw := range changes {
		c := obj(raw)
		if c["kind"] != "articles" {
			continue
		}
		id := str(c["id"])
		paths := t.all("SELECT path FROM article_assets WHERE article=?", id)
		if len(paths) == 0 {
			continue
		}
		refs := articleImages(str(obj(c["value"])["body"]))
		for _, row := range paths {
			if !refs[str(row["path"])] {
				t.run("DELETE FROM article_assets WHERE article=? AND path=?", id, row["path"])
			}
		}
	}
}

// Validate the container without allocating attacker-controlled pixel buffers.
func assetMatches(data []byte, format string) bool {
	cfg, kind, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || kind != format || cfg.Width < 1 || cfg.Height < 1 {
		return false
	}
	switch kind {
	case "png":
		return bytes.HasSuffix(data, []byte("\x00\x00\x00\x00IEND\xaeB\x60\x82"))
	case "jpeg":
		return bytes.Contains(data, []byte{0xff, 0xd9})
	case "gif":
		return data[len(data)-1] == 0x3b
	case "webp":
		return int(binary.LittleEndian.Uint32(data[4:8])) == len(data)-8
	}
	return false
}

// The database is the library boundary. Recovery rotates the epoch but keeps
// its contents. Restore atomically replaces both articles and their images.
func (t tx) articleAsset(d, b M, upload bool) M {
	check(in(d["role"], "reader", "writer", "editor") && (!upload || d["role"] != "reader"), 403, "forbidden")
	check(b["epoch"] == hash(t.get("epoch")), 410, "reset_required")
	id, p := str(b["articleId"]), str(b["path"])
	format := assetFormat(p)
	require(valid(id) && format != "")
	fields := 3
	if upload {
		fields++
		if previous, ok := b["previousSha256"]; ok {
			require(assetSHA256.MatchString(str(previous)))
			fields++
		}
	}
	require(len(b) == fields)
	view := parse(t.get("view"))
	referenced := false
	for _, v := range arr(section(obj(view["packet"]), "articles")["articles"]) {
		if a := obj(v); a["id"] == id {
			referenced = articleImages(str(a["body"]))[p]
			break
		}
	}
	check(referenced, 404, "not_found")
	stored, _ := t.one("SELECT data FROM article_assets WHERE article=? AND path=?", id, p)["data"].([]byte)
	if !upload {
		check(len(stored) > 0 && assetMatches(stored, format), 404, "not_found")
		return M{"mime": "image/" + format, "data": stored}
	}
	encoded := str(b["dataBase64"])
	check(len(encoded) <= assetEncodedMax, 413, "too_large")
	require(encoded != "" && !strings.ContainsAny(encoded, "\r\n"))
	data, err := base64.StdEncoding.Strict().DecodeString(encoded)
	require(err == nil)
	check(len(data) <= assetMax, 413, "too_large")
	require(assetMatches(data, format))
	if stored == nil {
		t.run("INSERT INTO article_assets(article,path,data) VALUES(?,?,?)", id, p, data)
	} else if !bytes.Equal(stored, data) {
		// The immediate SQLite transaction covers both the read and the update.
		// A lost response can be retried even when its previous hash is stale.
		check(b["previousSha256"] == fmt.Sprintf("%x", sha256.Sum256(stored)), 409, "asset_conflict")
		t.run("UPDATE article_assets SET data=? WHERE article=? AND path=?", data, id, p)
	}
	return M{"ok": true}
}
