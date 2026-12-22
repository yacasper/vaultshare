// Command vaultshare backs up and recovers secrets using encryption and
// Shamir's Secret Sharing.
package main

import (
	"os"

	"github.com/yacasper/vaultshare/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
