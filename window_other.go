//go:build !windows

package main

func openWindow(u string) bool { return false }
func hasConsole() bool         { return true }
