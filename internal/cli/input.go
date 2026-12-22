package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"

	"github.com/spf13/pflag"

	"github.com/yacasper/vaultshare/internal/bundle"
	"github.com/yacasper/vaultshare/internal/recovery"
)

// sources names the files of an existing bundle.
type sources struct {
	payload string
	shares  []string
}

func (s *sources) register(flags *pflag.FlagSet) {
	flags.StringVarP(&s.payload, "payload", "p", "", "Payload file (.vsb)")
	flags.StringArrayVarP(&s.shares, "share", "s", nil, "Share file (.vss); repeat for every Share")
}

// load reads the bundle files and asks for the missing ones. If partial is set,
// the user may stop before the threshold is reached.
func (e *env) load(s sources, partial bool) (bundle.Payload, []recovery.NamedShare, error) {
	payload, err := e.loadPayload(s.payload)
	if err != nil {
		return bundle.Payload{}, nil, err
	}
	shares, err := recovery.LoadShares(s.shares)
	if err != nil {
		return bundle.Payload{}, nil, err
	}
	checked, err := recovery.Check(payload, shares)
	if err != nil {
		return bundle.Payload{}, nil, err
	}
	for _, name := range checked.Duplicates {
		e.note("Warning: %s repeats another Share and does not count.", name)
	}
	shares = checked.Distinct
	if e.interactive {
		shares, err = e.askShares(payload, shares, partial)
	}
	return payload, shares, err
}

func (e *env) loadPayload(path string) (bundle.Payload, error) {
	if path != "" {
		return recovery.LoadPayload(path)
	}
	if !e.interactive {
		return bundle.Payload{}, usageError("--payload is required")
	}
	for {
		path, err := e.askPath("Payload file (.vsb)", "")
		if err != nil {
			return bundle.Payload{}, err
		}
		if path == "" {
			continue
		}
		payload, err := recovery.LoadPayload(path)
		if err == nil {
			return payload, nil
		}
		e.report(err)
	}
}

func (e *env) askShares(payload bundle.Payload, shares []recovery.NamedShare, partial bool) ([]recovery.NamedShare, error) {
	need := int(payload.Threshold)
	if partial && len(shares) < need {
		e.note("Press Enter without a path if you have no more Shares.")
	}
	for len(shares) < need {
		path, err := e.askPath(fmt.Sprintf("Share %d of %d (.vss)", len(shares)+1, need), "")
		if err != nil {
			return nil, err
		}
		if path == "" {
			if partial {
				break
			}
			continue
		}
		added, err := recovery.LoadShares([]string{path})
		if err != nil {
			e.report(err)
			continue
		}
		checked, err := recovery.Check(payload, slices.Concat(shares, added))
		switch {
		case err != nil:
			e.report(err)
		case len(checked.Duplicates) > 0:
			e.note("This Share was already added. Choose another one.")
		default:
			shares = checked.Distinct
		}
	}
	return shares, nil
}

// scheme holds the number of Shares and the threshold.
type scheme struct {
	shares, threshold uint8
	output            string
	usb               bool // Prepare a folder for every holder.
	flags             *pflag.FlagSet
}

func (s *scheme) register(flags *pflag.FlagSet, shares, threshold uint8, output string) {
	s.flags = flags
	flags.Uint8VarP(&s.shares, "shares", "n", shares, "number of Shares, 2 to 255")
	flags.Uint8VarP(&s.threshold, "threshold", "k", threshold, "Shares needed for recovery")
	flags.StringVarP(&s.output, "output", "o", output, "directory for the new bundle")
	flags.BoolVar(&s.usb, "usb", false, "prepare a folder for the USB drive of every holder")
}

// complete asks for everything that was not given as a flag.
func (e *env) complete(s *scheme) error {
	if e.interactive {
		if err := e.askNumber(s, "shares", "Number of shares", &s.shares, 2, 255); err != nil {
			return err
		}
		if s.threshold > s.shares && !s.flags.Changed("threshold") {
			s.threshold = s.shares
		}
		if s.shares >= 2 {
			if err := e.askNumber(s, "threshold", "Recovery threshold", &s.threshold, 2, s.shares); err != nil {
				return err
			}
		}
	}
	if s.shares < 2 || s.threshold < 2 || s.threshold > s.shares {
		return usageError("a threshold of %d of %d shares is not possible: use 2 to 255 shares and a threshold from 2 to the number of shares",
			s.threshold, s.shares)
	}
	if err := e.askOutput(s); err != nil {
		return err
	}
	if e.interactive && !s.flags.Changed("usb") {
		var err error
		s.usb, err = e.confirm("Prepare a folder for the USB drive of every holder?", "yes")
		return err
	}
	return nil
}

func (e *env) askOutput(s *scheme) error {
	for e.interactive && !s.flags.Changed("output") {
		dir, err := e.askPath("Output directory", s.output)
		if err != nil {
			return err
		}
		if err := checkOutput(dir); err != nil {
			e.report(err)
			continue
		}
		s.output = dir
		return nil
	}
	return checkOutput(s.output)
}

func (e *env) askNumber(s *scheme, flag, question string, value *uint8, low, high uint8) error {
	if s.flags.Changed(flag) {
		return nil
	}
	for {
		answer, err := e.ask(question, strconv.Itoa(int(*value)))
		if err != nil {
			return err
		}
		n, err := strconv.ParseUint(answer, 10, 8)
		if err == nil && n >= uint64(low) && n <= uint64(high) {
			*value = uint8(n)
			return nil
		}
		e.note("Enter a number from %d to %d.", low, high)
	}
}

// checkOutput finds an existing bundle early, before the user types a secret.
func checkOutput(dir string) error {
	if dir == "" {
		return usageError("the output directory is empty")
	}
	path := filepath.Join(dir, recovery.PayloadFileName)
	switch _, err := os.Lstat(path); {
	case err == nil:
		return &fs.PathError{Op: "create", Path: path, Err: fs.ErrExist}
	case errors.Is(err, fs.ErrNotExist):
		return nil
	default:
		return err
	}
}
