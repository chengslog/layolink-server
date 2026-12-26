package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStorageGuards(t *testing.T) {
	reject := func(name string, f func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Errorf("accepted %s", name)
			}
		}()
		f()
	}
	table := "1 0 8:1 /project/data /data rw - ext4 /dev/device rw\n2 0 8:1 /project/private /private rw - ext4 /dev/device rw\n"
	verifySiblings(table)
	for _, bad := range []string{"", strings.Replace(table, "/project/private", "/other/private", 1), table + table, table + "3 0 8:1 /x /private/layolink rw - ext4 /dev/device rw\n"} {
		reject("missing, nested or unrelated mounts", func() { verifySiblings(bad) })
	}
	entries := func(names ...string) []os.DirEntry {
		d := t.TempDir()
		for _, name := range names {
			must(os.Mkdir(filepath.Join(d, name), 0700))
		}
		files, e := os.ReadDir(d)
		must(e)
		return files
	}
	prev := pairedPrefix + strings.Repeat("a", 32)
	blank := blankPrefix + strings.Repeat("0", 32)
	if storageTag(entries(prev, "layolink")) != prev || storageTag(entries(blank)) != blank {
		t.Fatal("pair markers")
	}
	for _, names := range [][]string{nil, {"sync.db"}, {blank, "sync.db"}, {prev, blank}, {prev + "x"}, {pairedPrefix + "bad"}} {
		files := entries(names...)
		reject("ambiguous pair", func() { storageTag(files) })
	}
}
