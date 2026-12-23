//go:build !windows

package main

import (
	"os"
	"syscall"
)

const strictMode = true

func lockDir(dir string) *os.File {
	syscall.Umask(0077)
	f, err := os.Open(dir)
	must(err)
	must(syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB))
	return f
}
