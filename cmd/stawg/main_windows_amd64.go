//go:build windows && amd64

// Dedicated SCM worker for the actual AmneziaWG DLL. No network operations
// are exposed to the desktop or accepted on a public control endpoint.
package main

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"securetunnel/windows/internal/engine"
	"securetunnel/windows/internal/staging"
)

// sameDirectory compares absolute directories the way Windows does: case
// insensitively, after cleaning, so an 8.3 or mixed-case spelling of our own
// directory is not mistaken for a hostile one.
func sameDirectory(a, b string) bool {
	if !filepath.IsAbs(a) || !filepath.IsAbs(b) {
		return false
	}
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

func main() {
	if len(os.Args) != 4 {
		os.Exit(2)
	}
	exe, e := os.Executable()
	if e != nil || !sameDirectory(filepath.Dir(exe), filepath.Dir(os.Args[1])) ||
		!strings.EqualFold(filepath.Base(os.Args[1]), "tunnel.dll") {
		os.Exit(2)
	}
	// Limit implicit DLL loading to the application and system directories.
	if e = windows.SetDefaultDllDirectories(windows.LOAD_LIBRARY_SEARCH_APPLICATION_DIR | windows.LOAD_LIBRARY_SEARCH_SYSTEM32); e != nil {
		os.Exit(2)
	}
	raw, e := staging.Read(os.Args[3])
	if e != nil {
		os.Exit(3)
	}
	err := engine.RunAmneziaService(os.Args[1], os.Args[2], string(raw))
	for i := range raw {
		raw[i] = 0
	}
	if err != nil {
		os.Exit(4)
	}
}
