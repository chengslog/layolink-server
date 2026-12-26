//go:build !linux

package main

import (
	"fmt"
	"os"
)

func checkStorage(bool) bool { panic("Linux only") }

func serviceEntry() {}

func directoryCommand(args []string) bool {
	if args[0] != "init-directories" {
		return false
	}
	fmt.Println("仅 Linux 支持目录初始化，已跳过。")
	return true
}

// Managed entry points are never available outside the Linux image.
func verifyManagedPair()        { panic("Linux only") }
func manageVaultDirectory(bool) { panic("Linux only") }
func beforeManagedDB(bool)      { panic("Linux only") }

func bootstrapRead(p string) ([]byte, error) { return os.ReadFile(p) }
func managedHealthCheck() func() bool        { panic("Linux only") }

func checkManagedOutput(*os.File) error { return nil }

func openRouteStorage(vault, storeOpenMode) routeStorage { panic("Linux only") }
