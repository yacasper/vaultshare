//go:build unix

package cli

import (
	"os"
	"syscall"
)

func enableEscapes(*os.File) bool { return true }

// disableCoreDumps keeps secrets out of core files if the program crashes. This
// is an extra precaution, so a failure is ignored.
func disableCoreDumps() {
	_ = syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{})
}
