package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestApprovedArtwork(t *testing.T) {
	for file, digest := range map[string]string{
		"logo-horizontal.svg": "a846d2e6413c91658383aef3b75cfd008106e8a6451a7ee3593d2ee537643d91",
		"logo-vertical.svg":   "644459514185115f8a850464fde3e5a38847535a1f194e82e894f390295efccc",
	} {
		raw, err := resources.ReadFile("web/" + file)
		if err != nil || hash(string(raw)) != digest {
			t.Fatalf("approved artwork mismatch: %s", file)
		}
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
