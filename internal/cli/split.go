package cli

import (
	"bytes"
	"fmt"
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
	choice, err := e.choose(2)
	if err != nil || choice == 1 {
		return bundle.Content{}, err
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
	layout := recovery.Layout{Cards: s.cards}
	if s.usb {
		layout.Note = holderNote(n, k, s.cards)
	}
	saved, err := recovery.Save(s.output, b, layout)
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
	if s.cards {
		e.say("\nCards to print:")
		e.sayList(saved.Cards)
		if saved.PayloadCard != "" {
			e.say("  %s", saved.PayloadCard)
		} else {
			e.say("The encrypted secret is too large for a QR code, so the cards hold only the\nShares. Recovery from paper also needs %s.", recovery.PayloadFileName)
		}
	}
	e.say("\nThreshold: %d of %d\n\nWhat to do now:", k, n)
	for i, step := range nextSteps(s, k, saved.PayloadCard != "") {
		e.say("  %d. %s", i+1, strings.ReplaceAll(step, "\n", "\n     "))
	}
	if n == k {
		e.say("\nWarning: all %d Shares are needed. If one is lost, the secret is lost too.", n)
	}
	return nil
}

func nextSteps(s *scheme, threshold uint8, payloadCard bool) []string {
	var steps []string
	if s.usb {
		steps = append(steps, fmt.Sprintf(`Copy the content of every folder to its own USB drive, and give each drive
to a different person. Any %d holders together can recover the secret, even
without you.`, threshold), `Add VaultShare for Windows and macOS to the drives:
`+releasesURL)
	} else {
		steps = append(steps, fmt.Sprintf(`Give every holder one Share. Any %d holders together can recover the secret,
but only with the Payload.`, threshold))
	}
	if s.cards {
		steps = append(steps, `Open the cards in a browser, print them on your own printer, and give every
holder the card with their Share. A card is as sensitive as the Share itself.`)
	}
	switch {
	case !s.usb:
		// The holders may be meant to wait, so the Payload stays apart.
		step := `Put copies of the Payload in at least two safe places, such as a bank and a
notary, and tell the holders where they are. Without the Payload, the Shares
are useless. Give the holders a copy only if they may recover the secret at
any time, even without you.`
		if payloadCard {
			step += "\nPrint the Payload card as a spare."
		}
		steps = append(steps, step)
	case payloadCard:
		steps = append(steps, `Keep a copy of the Payload yourself, and print its card as a spare. Without
the Payload, the Shares are useless.`)
	default:
		steps = append(steps, "Keep a copy of the Payload yourself. Without it, the Shares are useless.")
	}
	files := "Shares from this folder"
	switch {
	case s.usb:
		files = "folders from this computer"
	case s.cards:
		files = "Shares and their cards from this folder"
	}
	return append(steps, "Delete the "+files+`. Until then, anyone who can
read them can recover the secret.`, `Check the files once a year: choose "Check Bundle" in the menu, or run
"vaultshare verify".`)
}

func (e *env) sayList(paths []string) {
	for _, path := range paths {
		e.say("  %s", path)
	}
}
