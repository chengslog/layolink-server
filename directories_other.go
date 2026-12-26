//go:build !linux

package main

import "fmt"

func checkStorage(bool) bool { panic("Linux only") }

func serviceEntry() {}

func directoryCommand(args []string) bool {
	if args[0] != "init-directories" {
		return false
	}
	fmt.Println("仅 Linux 支持目录初始化，已跳过。")
	return true
}
