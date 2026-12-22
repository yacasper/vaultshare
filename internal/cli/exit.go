package cli

import "errors"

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

func exitCode(err error) int {
	if err == nil {
		return ExitOK
	}
	if e, ok := errors.AsType[*exitError](err); ok {
		return e.code
	}
	return ExitGeneral
}
