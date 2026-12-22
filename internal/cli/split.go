package cli

import (
	"bytes"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/yacasper/vaultshare/internal/bundle"
	"github.com/yacasper/vaultshare/internal/crypto"
	"github.com/yacasper/vaultshare/internal/recovery"
	"github.com/yacasper/vaultshare/internal/storage"
)

func newSplitCommand(e *env) *cobra.Command {
	var s scheme
	var file string
	var stdin bool
	cmd := &cobra.Command{
		Use:   "split",
		Short: "Create a recovery bundle",
		Long: `Encrypt a secret and split the encryption key into Shares.

By default the secret is typed in without being displayed. It can also be a file
(--file), or text from another program (--stdin). One line break at the end of
that text is removed. Secrets are never accepted as arguments, because other
programs can see those.`,
		Example: `  vaultshare split
  vaultshare split --shares 5 --threshold 3 --output ./backup
  vaultshare split --file ./keys.kdbx`,
		Args: usageArgs(cobra.NoArgs),
		RunE: func(*cobra.Command, []string) error {
			switch {
			case file != "" && stdin:
				return usageError("--file and --stdin cannot be used together")
			case stdin && e.inTerminal:
				return usageError("--stdin would display the secret while you type; run without it instead")
			case !e.interactive && file == "" && !stdin:
				return usageError("there is no terminal to ask for the secret; use --file or --stdin")
			}
			return e.split(&s, file, stdin)
		},
	}
	s.register(cmd.Flags(), 3, 2, "./vaultshare-output")
	cmd.Flags().StringVarP(&file, "file", "f", "", "use the content of this file as the secret")
	cmd.Flags().BoolVar(&stdin, "stdin", false, "read a text secret from standard input")
	return cmd
}

func (e *env) split(s *scheme, file string, stdin bool) error {
	if err := e.complete(s); err != nil {
		return err
	}
	kind, secret, err := e.readSecret(file, stdin)
	if err != nil {
		return err
	}
	defer crypto.Wipe(secret)

	e.note("Encrypting and verifying...")
	b, err := recovery.Create(kind, secret, s.shares, s.threshold, e.now())
	if err != nil {
		return err
	}
	defer b.Wipe()
	return e.save(s.output, b)
}

func (e *env) readSecret(file string, stdin bool) (bundle.Kind, []byte, error) {
	switch {
	case file != "":
		secret, err := storage.ReadFile(file, bundle.MaxSecretSize)
		if err == nil && len(secret) == 0 {
			err = usageError("%s is empty", file)
		}
		return bundle.KindFile, secret, err
	case stdin:
		data, err := storage.ReadAll(e.in, bundle.MaxSecretSize)
		if err != nil {
			return 0, nil, err
		}
		secret := bytes.TrimSuffix(bytes.TrimSuffix(data, []byte("\n")), []byte("\r"))
		if len(secret) == 0 || !utf8.Valid(secret) {
			crypto.Wipe(data)
			return 0, nil, usageError("standard input must hold non-empty UTF-8 text; use --file for other data")
		}
		return bundle.KindText, secret, nil
	default:
		secret, err := e.askPassword()
		if err == nil && !utf8.Valid(secret) {
			crypto.Wipe(secret)
			err = usageError("the secret is not valid UTF-8 text; use --file instead")
		}
		return bundle.KindText, secret, err
	}
}

// save stores a new bundle and explains what to do with it.
func (e *env) save(dir string, b *recovery.Bundle) error {
	saved, err := recovery.Save(dir, b)
	if err != nil {
		return err
	}
	n, k := b.Payload.TotalShares, b.Payload.Threshold
	e.say("Recovery bundle created and verified.\n\nPayload:\n  %s\n\nShares:", saved.Payload)
	for _, path := range saved.Shares {
		e.say("  %s", path)
	}
	e.say("\nThreshold: %d of %d", k, n)
	e.say(`
What to do now:
  1. Give every Share to a different person or keep it in a different place.
  2. Make several copies of the Payload. Never keep it together with enough
     Shares, and make sure that the holders can find it.
  3. Delete the Shares from this folder. Until then, anyone who can read the
     folder can recover the secret.
  4. Run "vaultshare drill" now and then to practice recovery.`)
	if n == k {
		e.say("\nWarning: all %d Shares are needed. If one is lost, the secret is lost too.", n)
	}
	return nil
}
