//go:build unix

package cli

import "os"

func enableEscapes(*os.File) bool { return true }
