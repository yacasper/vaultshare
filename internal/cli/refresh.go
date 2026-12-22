package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/yacasper/vaultshare/internal/recovery"
)

func newRefreshCommand(e *env) *cobra.Command {
	var s sources
	var next scheme
	cmd := &cobra.Command{
		Use:   "refresh",
		Short: "Replace a bundle with a new generation",
		Long: `Encrypt the same secret under a new key and create a new Payload and new Shares,
for example when somebody should no longer hold a Share.

The old Shares do not work with the new Payload. However, the old Payload with
enough old Shares still recovers the secret, so destroy the old files. If they
may already have been copied, change the secret itself.`,
		Example: `  vaultshare refresh
  vaultshare refresh -p payload.vsb -s share-1.vss -s share-2.vss --output ./new-bundle`,
		Args: usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			payload, shares, err := e.load(s, false)
			if err != nil {
				return err
			}
			defer recovery.WipeShares(shares)
			if !cmd.Flags().Changed("shares") {
				next.shares = payload.TotalShares
			}
			if !cmd.Flags().Changed("threshold") {
				next.threshold = payload.Threshold
			}
			if !cmd.Flags().Changed("output") {
				next.output = fmt.Sprintf("./vaultshare-generation-%d", uint64(payload.Generation)+1)
			}
			if err := e.complete(&next); err != nil {
				return err
			}
			e.note("Encrypting and verifying...")
			b, err := recovery.Refresh(payload, shares, next.shares, next.threshold, e.now())
			if err != nil {
				return err
			}
			defer b.Wipe()
			if err := e.save(next.output, b); err != nil {
				return err
			}
			e.say(`
Important: the old Payload with %d old Shares still recovers the secret.
Once the new files are in place, destroy all old Shares and every copy of the old
Payload, including those of the holders. If you cannot be sure that all of them
are gone, change the secret itself.

If you no longer trust a holder, change the secret itself: a refresh does not
take away access.`, payload.Threshold)
			return nil
		},
	}
	s.register(cmd.Flags())
	next.register(cmd.Flags(), 0, 0, "")
	for flag, def := range map[string]string{
		"shares": "same as before", "threshold": "same as before", "output": "./vaultshare-generation-<number>",
	} {
		cmd.Flags().Lookup(flag).Usage += " (default: " + def + ")"
	}
	return cmd
}
