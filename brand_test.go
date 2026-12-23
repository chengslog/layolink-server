package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApprovedArtwork(t *testing.T) {
	var motif string
	for file, digest := range map[string]string{
		"logo-horizontal.svg": "f2a42b9a66597811bbbd9984ed84ea128a45c56cf70e43c97dce6b07c56e5c77",
		"logo-vertical.svg":   "76b13b23ab4817c146b7827c4556c0f4bcdca4d695e3606b501434b1a0aa61aa",
	} {
		raw, err := resources.ReadFile("web/" + file)
		if err != nil || hash(string(raw)) != digest {
			t.Fatalf("approved artwork mismatch: %s", file)
		}
		_, icon, ok := strings.Cut(string(raw), `<g id="emblem"`)
		icon, _, end := strings.Cut(icon, `<g fill-rule="nonzero">`)
		if !ok || !end || strings.Count(icon, "<circle ") != 39 || !strings.Contains(icon, "stroke-dasharray") || strings.Contains(icon, "<image") || (motif != "" && motif != icon) {
			t.Fatalf("missing or divergent vector emblem in %s", file)
		}
		motif = icon
	}
}

func TestVolumeBinding(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	must(os.Mkdir(data, 0700))
	v := newVault(filepath.Join(dir, "private"))
	link := v.bind(data, true)
	if link.Ready || !link.Migrated || v.bind(data, true) != link {
		t.Fatal("interrupted setup did not resume")
	}
	must(os.WriteFile(filepath.Join(data, "sync.db"), []byte("fixture"), 0600))
	link.Ready = true
	must(v.save("volumes", link))
	if v.bind(data, false) != link {
		t.Fatal("migration state lost on restart")
	}
	reject := func(fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatal("orphan volume accepted")
			}
		}()
		fn()
	}
	reject(func() { newVault(filepath.Join(dir, "other")).bind(data, false) })
	other := filepath.Join(dir, "empty")
	must(os.Mkdir(other, 0700))
	reject(func() { v.bind(other, true) })
	must(os.Remove(filepath.Join(data, "sync.db")))
	reject(func() { v.bind(data, true) })
}
