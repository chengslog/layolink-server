//go:build windows

package main

import "os"

const strictMode = false

func lockDir(dir string) *os.File { f, e := os.Open(dir); must(e); return f }
