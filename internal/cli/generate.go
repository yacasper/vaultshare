package cli

import (
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/yacasper/vaultshare/internal/crypto"
)

const (
	minLength = 8
	maxLength = 1024
	ambiguous = "0O1lI|5S2Z8B`'\""
)

var charsets = []struct{ name, characters string }{
	{"lower", "abcdefghijklmnopqrstuvwxyz"},
	{"upper", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
	{"digits", "0123456789"},
	{"symbols", "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"},
}

func newGenerateCommand(e *env) *cobra.Command {
	var length int
	var names []string
	var unambiguous, stdout bool
	cmd := &cobra.Command{
		Use:   "generate",
		Short: "Create a random secret",
		Long: `Create a random secret, such as a master password. It contains at least one
character from every chosen set and is not saved anywhere.`,
		Example: `  vaultshare generate --length 32
  vaultshare generate --charset lower,digits --unambiguous
  vaultshare generate --stdout | vaultshare split --stdin`,
		Args: usageArgs(cobra.NoArgs),
		RunE: func(*cobra.Command, []string) error {
			if length < minLength || length > maxLength {
				return usageError("length must be from %d to %d", minLength, maxLength)
			}
			sets, err := selectCharsets(names, unambiguous)
			if err != nil {
				return err
			}
			if !stdout && !e.interactive {
				return usageError("there is no terminal to show the secret; use --stdout")
			}
			secret, err := crypto.RandomString(length, sets...)
			if err != nil {
				return err
			}
			defer crypto.Wipe(secret)
			if !stdout {
				yes, err := e.confirm("A secret is ready. Show it on this screen?", "no")
				if err != nil || !yes {
					return err
				}
				return e.show(secret)
			}
			e.note(stdoutWarning)
			if _, err := e.out.Write(secret); err != nil {
				return err
			}
			e.say("")
			return nil
		},
	}
	cmd.Flags().IntVarP(&length, "length", "l", 32, "number of characters, 8 to 1024")
	cmd.Flags().StringSliceVarP(&names, "charset", "c", []string{"lower", "upper", "digits", "symbols"}, "character sets to use")
	cmd.Flags().BoolVar(&unambiguous, "unambiguous", false, "leave out characters that look alike, such as 0 and O")
	cmd.Flags().BoolVar(&stdout, "stdout", false, "write the secret to standard output")
	return cmd
}

func selectCharsets(names []string, unambiguous bool) ([]string, error) {
	var sets []string
	for _, charset := range charsets {
		if !slices.Contains(names, charset.name) {
			continue
		}
		characters := charset.characters
		if unambiguous {
			characters = strings.Map(func(r rune) rune {
				if strings.ContainsRune(ambiguous, r) {
					return -1
				}
				return r
			}, characters)
		}
		sets = append(sets, characters)
	}
	for _, name := range names {
		if !slices.ContainsFunc(charsets, func(c struct{ name, characters string }) bool { return c.name == name }) {
			return nil, usageError("unknown character set %q: use lower, upper, digits or symbols", name)
		}
	}
	if len(sets) == 0 {
		return nil, usageError("choose at least one character set")
	}
	return sets, nil
}
