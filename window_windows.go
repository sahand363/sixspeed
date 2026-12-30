//go:build windows

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	webview2 "github.com/jchv/go-webview2"
)

var procGetConsoleWindow = syscall.NewLazyDLL("kernel32.dll").NewProc("GetConsoleWindow")

// openWindow shows the page in its own window (WebView2, built into
// Windows 10 and 11) and returns when the window is closed. It returns
// false when WebView2 is not available, and the page opens in the browser.
func openWindow(u string) bool {
	runtime.LockOSThread()
	data := filepath.Join(os.Getenv("LOCALAPPDATA"), "SixSpeed")
	w := webview2.NewWithOptions(webview2.WebViewOptions{
		DataPath:      data,
		AutoFocus:     true,
		WindowOptions: webview2.WindowOptions{Title: "SixSpeed " + version, Width: 1180, Height: 860, Center: true},
	})
	if w == nil {
		return false
	}
	defer w.Destroy()
	w.Navigate(u)
	w.Run()
	return true
}

// hasConsole: false for the window build (-H windowsgui)
func hasConsole() bool {
	r, _, _ := procGetConsoleWindow.Call()
	return r != 0
}
