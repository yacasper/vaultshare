package cli

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/yacasper/vaultshare/internal/bundle"
	"github.com/yacasper/vaultshare/internal/recovery"
)

func newVerifyCommand(e *env) *cobra.Command {
	var s sources
	cmd := &cobra.Command{
		Use:   "verify [file...]",
		Short: "Check a bundle without revealing the secret",
		Long: `Check bundle files. How much can be checked depends on what is given:

  one Share                        only its structure
  Payload and too few Shares       whether they belong together
  Payload and enough Shares        whether the secret can be recovered

The secret is never displayed or saved.`,
		Example: `  vaultshare verify share-1.vss
  vaultshare verify payload.vsb share-1.vss share-2.vss
  vaultshare verify --folder ./files
  vaultshare verify --payload payload.vsb --share share-1.vss --share share-2.vss`,
		RunE: func(_ *cobra.Command, args []string) error {
			if len(args) == 0 && s.folder == "" && s.payload == "" && len(s.shares) == 0 {
				if !e.interactive {
					return usageError("no files to verify")
				}
				e.note("The secret will not be shown or saved. Do this about once a year.\n")
				payload, shares, err := e.load(s, true)
				if err != nil {
					return err
				}
				if err := e.verify(&payload, shares); err != nil {
					return err
				}
				e.note("Return every Share to its place, and delete any copies made for this check.")
				return nil
			}
			payload, shares, err := e.loadMixed(s, args)
			if err != nil {
				return err
			}
			return e.verify(payload, shares)
		},
	}
	s.register(cmd.Flags())
	return cmd
}

// loadMixed loads files whose type may be unknown.
func (e *env) loadMixed(s sources, paths []string) (*bundle.Payload, []recovery.NamedShare, error) {
	var payload *bundle.Payload
	var found *recovery.Folder
	if s.payload != "" || s.folder != "" {
		p, folder, err := e.loadPayload(s)
		if err != nil {
			return nil, nil, err
		}
		payload, found = &p, folder
	}
	shares, err := recovery.LoadShares(s.shares)
	if err != nil {
		return nil, nil, err
	}
	for _, path := range paths {
		p, share, err := recovery.Load(path)
		switch {
		case err != nil:
			return nil, nil, err
		case share != nil:
			shares = append(shares, *share)
		case payload != nil:
			return nil, nil, usageError("%s is a second Payload; verify one bundle at a time", path)
		default:
			payload = p
		}
	}
	if found != nil {
		shares = e.addFound(*payload, shares, found)
	}
	return payload, shares, nil
}

func (e *env) verify(payload *bundle.Payload, shares []recovery.NamedShare) error {
	defer recovery.WipeShares(shares)
	if payload == nil {
		for _, share := range shares[1:] {
			if !share.Equal(shares[0].Meta) {
				return fmt.Errorf("%s and %s: %w", shares[0].Name, share.Name, errDifferentBundles)
			}
		}
		e.say("Structure check passed: %d file(s) are well formed.", len(shares))
		e.say("This does not prove that a Share is genuine. Add the Payload to check that.")
		return nil
	}
	checked, err := recovery.Check(*payload, shares)
	if err != nil {
		return err
	}
	for _, name := range checked.Duplicates {
		e.note("Warning: %s repeats another Share and does not count.", name)
	}
	have, need := len(checked.Distinct), int(payload.Threshold)
	switch {
	case have == 0:
		e.say("Structure check passed: the Payload is well formed.")
		e.say("Add %d Shares to check that the secret can be recovered.", need)
		return nil
	case have < need:
		e.say("Match check passed: %d Share(s) belong to this Payload.", have)
		e.say("Recovery was NOT tested: it needs %d Shares.", need)
		return nil
	}
	secret, err := recovery.Restore(*payload, checked.Distinct)
	if err != nil {
		return err
	}
	secret.Wipe()
	e.say("Full check passed: the secret can be recovered from these files.")
	e.sayUntested(*payload, checked.Distinct)
	return nil
}

var errDifferentBundles = withCode(ExitMismatch, fmt.Errorf("the Shares belong to different bundles or generations"))

func (e *env) sayUntested(payload bundle.Payload, tested []recovery.NamedShare) {
	var missing []string
	for i := 1; i <= int(payload.TotalShares); i++ {
		if !slices.ContainsFunc(tested, func(s recovery.NamedShare) bool { return int(s.Index) == i }) {
			missing = append(missing, strconv.Itoa(i))
		}
	}
	if len(missing) > 0 {
		e.say("Not tested: Share %s.", strings.Join(missing, ", "))
	}
}

func newDrillCommand(e *env) *cobra.Command {
	return &cobra.Command{
		Use:   "drill",
		Short: "Practice recovery step by step",
		Long: `Practice recovering a secret, step by step, without revealing it.

Do this after creating a bundle and about once a year. It shows whether you can
still find the Payload and enough Shares, and whether they work.`,
		Args: usageArgs(cobra.NoArgs),
		RunE: func(*cobra.Command, []string) error {
			if !e.interactive {
				return usageError("drill needs a terminal; use verify in scripts")
			}
			e.note("This is a practice run. The secret will not be shown or saved.\n")
			e.note("Step 1. Find the Payload. It is the file that ends in .vsb.")
			payload, found, err := e.loadPayload(sources{})
			if err != nil {
				return err
			}
			e.note("\nStep 2. Collect %d of the %d Shares. They end in .vss.", payload.Threshold, payload.TotalShares)
			shares, err := e.askShares(payload, e.addFound(payload, nil, found), true)
			if err != nil {
				return err
			}
			defer recovery.WipeShares(shares)
			e.note("\nStep 3. Trying to recover the secret...\n")
			secret, err := recovery.Restore(payload, shares)
			if err != nil {
				e.say("The drill failed. In an emergency, these files would not be enough.")
				return err
			}
			secret.Wipe()
			e.say("The drill succeeded. These files recover the secret.")
			e.sayUntested(payload, shares)
			e.note("Return every Share to its place, and delete any copies made for this drill.")
			return nil
		},
	}
}
