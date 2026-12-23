// Package cli implements the VaultShare command-line interface.
package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

func newRootCommand(e *env) *cobra.Command {
	root := &cobra.Command{
		Use:   "vaultshare",
		Short: "Back up and recover secrets using encryption and Shamir's Secret Sharing",
		Long: `VaultShare encrypts a secret and splits the encryption key into Shares.
Recovering the secret takes the encrypted Payload and a set number of Shares.

Everything happens on this computer. VaultShare never uses the network.
Run it without arguments in a terminal to open a menu.

Exit codes:
  0  success
  1  general error
  2  invalid arguments
  3  invalid file
  4  not enough Shares
  5  a Share does not match
  6  the key cannot be reconstructed
  7  the Payload failed authentication
  8  file system error
  9  cancelled`,
		Args: usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if e.interactive {
				return e.menu()
			}
			return cmd.Help()
		},
		SilenceErrors:     true,
		SilenceUsage:      true,
		CompletionOptions: cobra.CompletionOptions{DisableDefaultCmd: true},
	}
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return withCode(ExitUsage, err)
	})
	root.AddCommand(
		newSplitCommand(e), newCombineCommand(e), newVerifyCommand(e), newDrillCommand(e),
		newInspectCommand(e), newRefreshCommand(e), newGenerateCommand(e), newVersionCommand(e),
	)
	return root
}

// usageArgs makes argument validation failures exit with ExitUsage.
func usageArgs(validate cobra.PositionalArgs) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		return withCode(ExitUsage, validate(cmd, args))
	}
}

// clearScreen moves to the top left corner and erases the visible text. The
// scrollback is kept.
const clearScreen = "\x1b[H\x1b[2J"

func (e *env) menu() error {
	items := []struct{ title, about, command string }{
		{"Create Recovery Bundle", "encrypt a secret and split the key", "split"},
		{"Recover Secret", "open a bundle with enough Shares", "combine"},
		{"Check Bundle", "test your files without showing the secret", "verify"},
		{"Refresh Bundle", "replace all Shares, for example if one is lost", "refresh"},
		{"Inspect File", "show what a file is", "inspect"},
		{"Generate Random Secret", "create a strong password", "generate"},
		{"Exit", "", ""},
	}
	e.clear()
	for {
		e.note("\nVAULTSHARE\nSecure Secret Recovery\n\nWhat would you like to do?\n")
		for i, item := range items {
			e.note("%s", strings.TrimRight(fmt.Sprintf("  %d. %-28s%s", i+1, item.title, item.about), " "))
		}
		e.note("\nVersion %s", strings.TrimPrefix(currentVersion(), "v"))
		answer, err := e.ask("\nSelect option", "")
		if errors.Is(err, errCancelled) {
			return nil
		}
		if err != nil {
			return err
		}
		if len(answer) != 1 || answer[0] < '1' || int(answer[0]-'0') > len(items) {
			e.note("Please enter a number from 1 to %d.", len(items))
			continue
		}
		command := items[answer[0]-'1'].command
		if command == "" {
			return nil
		}
		e.note("")
		// Errors are reported by run; the menu simply continues.
		e.run([]string{command})
		// The menu would push a long result off the screen.
		_, _ = fmt.Fprint(e.errOut, "\nPress Enter to return to the main menu. ")
		_, err = e.readLine()
		if errors.Is(err, errCancelled) {
			return nil
		}
		if err != nil {
			return err
		}
		e.clear()
	}
}

func (e *env) clear() {
	if e.altScreen {
		_, _ = fmt.Fprint(e.errOut, clearScreen)
	}
}
