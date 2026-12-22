package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/yacasper/vaultshare/internal/bundle"
	"github.com/yacasper/vaultshare/internal/crypto"
	"github.com/yacasper/vaultshare/internal/recovery"
	"github.com/yacasper/vaultshare/internal/storage"
)

// Exit codes are part of the public interface and must not change.
const (
	ExitOK             = 0
	ExitGeneral        = 1
	ExitUsage          = 2
	ExitInvalidFile    = 3
	ExitNotEnough      = 4
	ExitMismatch       = 5
	ExitReconstruction = 6
	ExitAuthentication = 7
	ExitFileSystem     = 8
	ExitCancelled      = 9
)

var errCancelled = errors.New("cancelled")

// exitError attaches an exit code to an error.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

func withCode(code int, err error) error {
	if err == nil {
		return nil
	}
	return &exitError{code: code, err: err}
}

func usageError(format string, args ...any) error {
	return withCode(ExitUsage, fmt.Errorf(format, args...))
}

func exitCode(err error) int {
	if err == nil {
		return ExitOK
	}
	if e, ok := errors.AsType[*exitError](err); ok {
		return e.code
	}
	for _, m := range []struct {
		target error
		code   int
	}{
		{errCancelled, ExitCancelled},
		// A failed verification wraps the reason, so it must come first.
		{recovery.ErrVerification, ExitFileSystem},
		{recovery.ErrNotEnoughShares, ExitNotEnough},
		{recovery.ErrReconstruction, ExitReconstruction},
		{crypto.ErrAuthentication, ExitAuthentication},
		{bundle.ErrMismatch, ExitMismatch},
		{bundle.ErrInvalid, ExitInvalidFile},
		{bundle.ErrUnsupported, ExitInvalidFile},
		{storage.ErrTooLarge, ExitInvalidFile},
		{storage.ErrNotRegular, ExitInvalidFile},
	} {
		if errors.Is(err, m.target) {
			return m.code
		}
	}
	if _, ok := errors.AsType[*fs.PathError](err); ok {
		return ExitFileSystem
	}
	if _, ok := errors.AsType[*os.LinkError](err); ok {
		return ExitFileSystem
	}
	return ExitGeneral
}

// hint suggests what to do about an error.
func hint(err error) string {
	switch {
	case errors.Is(err, bundle.ErrUnsupported):
		return "The file may come from a newer version of VaultShare. Try updating."
	case errors.Is(err, fs.ErrExist):
		return "VaultShare does not replace existing files. Choose another location."
	}
	switch exitCode(err) {
	case ExitNotEnough:
		return "Find more Shares of this bundle and try again."
	case ExitMismatch:
		return "Try again without this Share. If every Share is rejected, the Payload may be the wrong one."
	case ExitReconstruction, ExitAuthentication:
		return "The Payload was altered or damaged. Try another copy of it."
	}
	return ""
}
