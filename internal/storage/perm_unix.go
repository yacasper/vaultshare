//go:build unix

package storage

import "os"

// restrictToUser does nothing: files and directories are already created with
// modes 0600 and 0700.
func restrictToUser(string, bool) error { return nil }

// syncDir makes a rename durable. Errors are ignored because the data itself is
// already safe and some file systems do not support this.
func syncDir(path string) {
	if dir, err := os.Open(path); err == nil { //nolint:gosec // The user chooses the path.
		_ = dir.Sync()
		_ = dir.Close()
	}
}
