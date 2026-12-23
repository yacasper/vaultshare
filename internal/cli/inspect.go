package cli

import (
	"time"

	"github.com/spf13/cobra"

	"github.com/yacasper/vaultshare/internal/bundle"
	"github.com/yacasper/vaultshare/internal/recovery"
)

func newInspectCommand(e *env) *cobra.Command {
	return &cobra.Command{
		Use:     "inspect <file>",
		Short:   "Show the metadata of a Payload or Share",
		Example: "  vaultshare inspect share-1.vss",
		Args:    usageArgs(cobra.MaximumNArgs(1)),
		RunE: func(_ *cobra.Command, args []string) error {
			var path string
			if len(args) == 1 {
				path = args[0]
			}
			for path == "" {
				if !e.interactive {
					return usageError("no file to inspect")
				}
				var err error
				if path, err = e.askFile("File (.vsb or .vss) or QR code text"); err != nil {
					return err
				}
			}
			load := recovery.Load
			if isPasted(path) {
				load = func(text string) (*bundle.Payload, *recovery.NamedShare, error) {
					return recovery.Parse(pastedName, []byte(text))
				}
			}
			payload, share, err := load(path)
			if err != nil {
				return err
			}
			if payload != nil {
				e.inspect("Payload", payload.Meta)
				e.say("Encryption:      %s", bundle.PayloadCipher)
				e.say("Encrypted size:  %d bytes", len(payload.Ciphertext))
			} else {
				e.inspect("Share", share.Meta)
				e.say("Share index:     %d", share.Index)
			}
			e.say("\nThis information has not been authenticated. Use verify to check it.")
			return nil
		},
	}
}

func (e *env) inspect(kind string, m bundle.Meta) {
	e.say("File type:       %s", kind)
	e.say("Bundle ID:       %s", m.BundleID)
	e.say("Generation:      %d", m.Generation)
	e.say("Created:         %s", m.CreatedAt.Format(time.RFC3339))
	e.say("Threshold:       %d of %d Shares", m.Threshold, m.TotalShares)
	e.say("Format version:  %d", bundle.Version)
	e.say("Crypto profile:  %s", bundle.Profile)
	e.say("Key splitting:   %s", bundle.SecretSharing)
}
