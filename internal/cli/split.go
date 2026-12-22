package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"unicode"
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

By default VaultShare asks for the secret. Typed text is not displayed. The secret
can also be a file (--file), or text from another program (--stdin). One line break at the end of
that text is removed. Secrets are never accepted as arguments, because other
programs can see those.`,
		Example: `  vaultshare split
  vaultshare split --shares 5 --threshold 3 --output ./backup
  vaultshare split --file ./keys.kdbx --usb`,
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
	var secret bundle.Content
	var err error
	if e.interactive && file == "" && !stdin {
		// Read a file first, so that a wrong path is noticed at once.
		if secret, err = e.askSource(); err != nil {
			return err
		}
	}
	defer func() { crypto.Wipe(secret.Data) }()
	if err := e.complete(s); err != nil {
		return err
	}
	if secret.Data == nil {
		if secret, err = e.readSecret(file, stdin); err != nil {
			return err
		}
	}

	e.note("Encrypting and verifying...")
	b, err := recovery.Create(secret, s.shares, s.threshold, e.now())
	if err != nil {
		return err
	}
	defer b.Wipe()
	return e.save(s, b)
}

// askSource asks what to back up. It returns a file, or nothing if the
// secret is text that still has to be typed.
func (e *env) askSource() (bundle.Content, error) {
	e.note("What do you want to back up?\n  1. Text, such as a password\n  2. A file of up to %d MiB", bundle.MaxSecretSize>>20)
	for {
		answer, err := e.ask("Select option", "1")
		if err != nil {
			return bundle.Content{}, err
		}
		if answer == "1" {
			return bundle.Content{}, nil
		}
		if answer == "2" {
			break
		}
		e.note("Please enter 1 or 2.")
	}
	for {
		path, err := e.askPath("File to back up (drag it here, or complete the path with Tab)", "")
		if err != nil {
			return bundle.Content{}, err
		}
		if path == "" {
			continue
		}
		secret, err := e.readSecret(path, false)
		if err == nil {
			return secret, nil
		}
		e.report(err)
	}
}

func (e *env) readSecret(file string, stdin bool) (bundle.Content, error) {
	switch {
	case file != "":
		secret, err := storage.ReadFile(file, bundle.MaxSecretSize)
		if err == nil && len(secret) == 0 {
			err = usageError("%s is empty", file)
		}
		return bundle.Content{Kind: bundle.KindFile, Name: cleanFileName(filepath.Base(file)), Data: secret}, err
	case stdin:
		data, err := storage.ReadAll(e.in, bundle.MaxSecretSize)
		if err != nil {
			return bundle.Content{}, err
		}
		secret := bytes.TrimSuffix(bytes.TrimSuffix(data, []byte("\n")), []byte("\r"))
		if len(secret) == 0 || !utf8.Valid(secret) {
			crypto.Wipe(data)
			return bundle.Content{}, usageError("standard input must hold non-empty UTF-8 text; use --file for other data")
		}
		return bundle.Content{Kind: bundle.KindText, Data: secret}, nil
	default:
		secret, err := e.askPassword()
		if err == nil && !utf8.Valid(secret) {
			crypto.Wipe(secret)
			err = usageError("the secret is not valid UTF-8 text; use --file instead")
		}
		return bundle.Content{Kind: bundle.KindText, Data: secret}, err
	}
}

// cleanFileName makes a name safe to store, to show and to use on any system.
// It is applied to stored names again, because somebody else may have made the
// bundle: a name must not lead to another folder or disguise itself.
func cleanFileName(name string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || strings.ContainsRune(`<>:"/\|?*`, r) {
			return '_'
		}
		return r
	}, strings.ToValidUTF8(name, "_"))
	name = strings.TrimRight(strings.TrimSpace(name), " .")
	switch {
	case name == "" || len(name) >= bundle.MaxNameSize:
		return "recovered-file"
	case !filepath.IsLocal(name): // A device name on Windows, such as CON.
		return "_" + name
	}
	return name
}

// save stores a new bundle and explains what to do with it.
func (e *env) save(s *scheme, b *recovery.Bundle) error {
	n, k := b.Payload.TotalShares, b.Payload.Threshold
	var saved *recovery.Saved
	var err error
	if s.usb {
		saved, err = recovery.SaveForHolders(s.output, b, holderNote(n, k))
	} else {
		saved, err = recovery.Save(s.output, b)
	}
	if err != nil {
		return err
	}
	e.say("Recovery bundle created and verified.\n\nPayload:\n  %s", saved.Payload)
	if s.usb {
		e.say("\nFolders for the holders, each with the Payload, one Share and a short guide:")
		e.sayList(saved.Folders)
	} else {
		e.say("\nShares:")
		e.sayList(saved.Shares)
	}
	e.say("\nThreshold: %d of %d", k, n)
	if s.usb {
		e.say(`
What to do now:
  1. Copy the content of every folder to its own USB drive, and give each drive
     to a different person. Any %d holders together can recover the secret, even
     without you.
  2. Add VaultShare for Windows and macOS to the drives:
     %s
  3. Keep the Payload above yourself. Without it, the Shares are useless.
  4. Delete the folders from this computer. Until then, anyone who can read them
     can recover the secret.
  5. Check the files once a year: choose "Check Bundle" in the menu, or run
     "vaultshare verify".`, k, releasesURL)
	} else {
		e.say(`
What to do now:
  1. Give every holder one Share and a copy of the Payload. A single Share with
     the Payload does not reveal the secret. Any %d holders together can recover
     it, even without you.
  2. Keep a copy of the Payload yourself. Without it, the Shares are useless.
  3. Delete the Shares from this folder. Until then, anyone who can read the
     folder can recover the secret.
  4. Check the files once a year: choose "Check Bundle" in the menu, or run
     "vaultshare verify".`, k)
	}
	if n == k {
		e.say("\nWarning: all %d Shares are needed. If one is lost, the secret is lost too.", n)
	}
	return nil
}

func (e *env) sayList(paths []string) {
	for _, path := range paths {
		e.say("  %s", path)
	}
}
