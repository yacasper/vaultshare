package cli

import (
	"errors"
	"fmt"
	"io/fs"

	"github.com/spf13/cobra"

	"github.com/yacasper/vaultshare/internal/bundle"
	"github.com/yacasper/vaultshare/internal/recovery"
	"github.com/yacasper/vaultshare/internal/storage"
)

const stdoutWarning = "Warning: the secret is written to standard output, where other programs can record it."

func newCombineCommand(e *env) *cobra.Command {
	var s sources
	var output string
	var stdout, force bool
	cmd := &cobra.Command{
		Use:   "combine",
		Short: "Recover a secret",
		Long: `Recover a secret from the Payload and enough Shares.

With --folder, VaultShare finds the files itself. It looks in this folder and in
the folders directly inside it, and skips files that do not belong together.

Text can be shown in the terminal after confirmation. Use --output to save the
secret to a file, or --stdout to pass it to another program.`,
		Example: `  vaultshare combine
  vaultshare combine --folder ./files
  vaultshare combine --payload payload.vsb --share share-1.vss --share share-3.vss
  vaultshare combine -p payload.vsb -s share-1.vss -s share-3.vss --output keys.kdbx`,
		Args: usageArgs(cobra.NoArgs),
		RunE: func(*cobra.Command, []string) error {
			switch {
			case output != "" && stdout:
				return usageError("--output and --stdout cannot be used together")
			case force && output == "":
				return usageError("--force requires --output")
			case !e.interactive && output == "" && !stdout:
				return usageError("there is no terminal to show the secret; use --output or --stdout")
			}
			payload, shares, err := e.load(s, false)
			if err != nil {
				return err
			}
			defer recovery.WipeShares(shares)
			secret, err := recovery.Restore(payload, shares)
			if err != nil {
				return err
			}
			defer secret.Wipe()
			switch {
			case stdout:
				return e.pipe(secret)
			case output != "":
				if secret.Name != "" {
					e.note("Original file name: %s", cleanFileName(secret.Name))
				}
				return e.saveSecret(output, secret.Data, force)
			default:
				return e.present(secret)
			}
		},
	}
	s.register(cmd.Flags())
	cmd.Flags().StringVarP(&output, "output", "o", "", "save the secret to this file")
	cmd.Flags().BoolVar(&stdout, "stdout", false, "write the secret to standard output")
	cmd.Flags().BoolVar(&force, "force", false, "replace the output file if it exists")
	return cmd
}

func (e *env) pipe(secret *recovery.Secret) error {
	if e.outTerminal && (secret.Kind == bundle.KindFile || !printable(secret.Data)) {
		return usageError("the secret could disturb the terminal; use --output instead")
	}
	e.note(stdoutWarning)
	_, err := e.out.Write(secret.Data)
	return err
}

// present lets the user choose what happens with a recovered secret.
func (e *env) present(secret *recovery.Secret) error {
	e.note("\nRecovery successful.")
	if secret.Kind == bundle.KindText {
		yes, err := e.confirm("Show the secret on this screen?", "no")
		if err != nil {
			return err
		}
		if yes {
			return e.show(secret.Data)
		}
		e.note("The secret was not shown. Use --output to save it to a file.")
		return nil
	}
	e.note("The secret is a file of %d bytes.", len(secret.Data))
	name := ""
	if secret.Name != "" {
		name = cleanFileName(secret.Name)
		e.note("Press Enter to save it in the current folder under its original name.")
	} else {
		e.note("The bundle was made without the original file name, so choose one yourself.")
	}
	for {
		path, err := e.askPath("Save it as", name)
		if err != nil {
			return err
		}
		if path == "" {
			continue
		}
		err = e.saveSecret(path, secret.Data, false)
		if err == nil || errors.Is(err, errCancelled) {
			return err
		}
		e.report(err)
	}
}

func (e *env) saveSecret(path string, data []byte, force bool) error {
	err := storage.WriteFile(path, data, force)
	if errors.Is(err, fs.ErrExist) && !e.interactive {
		return withCode(ExitFileSystem, fmt.Errorf("%s exists; use --force to replace it", path))
	}
	if errors.Is(err, fs.ErrExist) {
		yes, askErr := e.confirm(path+" exists. Replace it?", "no")
		if askErr != nil {
			return askErr
		}
		if yes {
			err = storage.WriteFile(path, data, true)
		}
	}
	if err != nil {
		return err
	}
	e.say("Secret saved to %s", path)
	e.note("This file is not encrypted. Delete it when you no longer need it.")
	return nil
}
