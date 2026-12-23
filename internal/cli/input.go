package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/pflag"

	"github.com/yacasper/vaultshare/internal/bundle"
	"github.com/yacasper/vaultshare/internal/recovery"
)

// sources names the files of an existing bundle.
type sources struct {
	folder  string // Searched for the files that are not named.
	payload string
	shares  []string
}

func (s *sources) register(flags *pflag.FlagSet) {
	flags.StringVar(&s.folder, "folder", "", "folder with the Payload and Shares, or with folders that hold them")
	flags.StringVarP(&s.payload, "payload", "p", "", "Payload file (.vsb)")
	flags.StringArrayVarP(&s.shares, "share", "s", nil, "Share file (.vss); repeat for every Share")
}

// load reads the bundle files and asks for the missing ones. If partial is set,
// the user may stop before the threshold is reached.
func (e *env) load(s sources, partial bool) (bundle.Payload, []recovery.NamedShare, error) {
	payload, found, err := e.loadPayload(s)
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
	shares = e.addFound(payload, checked.Distinct, found)
	if e.interactive {
		shares, err = e.askShares(payload, shares, partial)
	}
	return payload, shares, err
}

// loadPayload also returns the content of the folder if one was given.
func (e *env) loadPayload(s sources) (bundle.Payload, *recovery.Folder, error) {
	switch {
	case s.payload != "":
		payload, err := recovery.LoadPayload(s.payload)
		if err != nil || s.folder == "" {
			return payload, nil, err
		}
		found, err := recovery.LoadFolder(s.folder)
		return payload, found, err
	case s.folder != "":
		return e.searchPayload(s.folder)
	case !e.interactive:
		return bundle.Payload{}, nil, usageError("use --folder or --payload")
	}
	for {
		path, err := e.askFile("Folder with the files, Payload file (.vsb) or QR code text")
		if err != nil {
			return bundle.Payload{}, nil, err
		}
		if path == "" {
			continue
		}
		var payload bundle.Payload
		var found *recovery.Folder
		switch {
		case isPasted(path):
			if payload, err = bundle.ParsePayload([]byte(path)); err != nil {
				err = fmt.Errorf("%s: %w", pastedName, err)
			}
		case isFolder(path):
			payload, found, err = e.searchPayload(path)
		default:
			payload, err = recovery.LoadPayload(path)
		}
		if err == nil {
			return payload, found, nil
		}
		e.report(err)
	}
}

// pastedName stands for the path in messages about pasted text.
const pastedName = "pasted text"

// isPasted recognizes the text of a QR code, which is the content of a file.
func isPasted(answer string) bool {
	return answer == "{" || strings.HasPrefix(answer, `{"`)
}

// askFile asks for a path, but also accepts the content of a bundle file. The
// text may arrive on several lines; an empty line ends it.
func (e *env) askFile(question string) (string, error) {
	answer, err := e.askPath(question, "")
	if err != nil || !isPasted(answer) {
		return answer, err
	}
	for len(answer) < bundle.MaxShareFileSize && !json.Valid([]byte(answer)) {
		line, err := e.askLine("Rest of the text, or Enter to stop", "")
		if err != nil {
			return "", err
		}
		if line == "" {
			break
		}
		answer += line
	}
	return answer, nil
}

func loadShare(answer string) ([]recovery.NamedShare, error) {
	if !isPasted(answer) {
		return recovery.LoadShares([]string{answer})
	}
	share, err := bundle.ParseShare([]byte(answer))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", pastedName, err)
	}
	return []recovery.NamedShare{{Name: pastedName, Share: share}}, nil
}

func isFolder(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// searchPayload never guesses which one of several different Payloads is meant.
func (e *env) searchPayload(folder string) (bundle.Payload, *recovery.Folder, error) {
	found, err := recovery.LoadFolder(folder)
	if err != nil {
		return bundle.Payload{}, nil, err
	}
	switch {
	case found.Payload == nil:
		e.noteSkipped(found.Skipped)
		err = withCode(ExitFileSystem, fmt.Errorf("%s contains no usable Payload (.vsb)", folder))
	case len(found.Conflicts) > 0:
		err = usageError("%s contains different Payloads; choose one file:\n  %s",
			folder, strings.Join(append([]string{found.PayloadPath}, found.Conflicts...), "\n  "))
	default:
		e.note("Found the Payload: %s", found.PayloadPath)
		return *found.Payload, found, nil
	}
	recovery.WipeShares(found.Shares)
	return bundle.Payload{}, nil, err
}

func (e *env) noteSkipped(reasons []error) {
	for _, reason := range reasons {
		e.note("Skipped %v", reason)
	}
}

// addFound adds the Shares from a folder that match the Payload. The user did
// not name these files, so others are skipped, and copies are normal.
func (e *env) addFound(payload bundle.Payload, shares []recovery.NamedShare, found *recovery.Folder) []recovery.NamedShare {
	if found == nil {
		return shares
	}
	e.noteSkipped(found.Skipped)
	for _, share := range found.Shares {
		if err := payload.CheckShare(share.Share); err != nil {
			e.note("Skipped %s: %v", share.Name, err)
		} else if !slices.ContainsFunc(shares, func(s recovery.NamedShare) bool { return s.Index == share.Index }) {
			e.note("Found Share %d: %s", share.Index, share.Name)
			shares = append(shares, share)
			continue
		}
		recovery.WipeShares([]recovery.NamedShare{share})
	}
	e.note("Shares: %d found, %d needed.", len(shares), payload.Threshold)
	return shares
}

func (e *env) askShares(payload bundle.Payload, shares []recovery.NamedShare, partial bool) ([]recovery.NamedShare, error) {
	need := int(payload.Threshold)
	if partial && len(shares) < need {
		e.note("Press Enter without a path if you have no more Shares.")
	}
	for len(shares) < need {
		path, err := e.askFile(fmt.Sprintf("Share %d of %d (.vss file, folder or QR code text)", len(shares)+1, need))
		if err != nil {
			return nil, err
		}
		if path == "" {
			if partial {
				break
			}
			continue
		}
		if isFolder(path) {
			found, err := recovery.LoadFolder(path)
			if err != nil {
				e.report(err)
				continue
			}
			shares = e.addFound(payload, shares, found)
			continue
		}
		added, err := loadShare(path)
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
	cards             bool // Add pages with QR codes.
	flags             *pflag.FlagSet
}

func (s *scheme) register(flags *pflag.FlagSet, shares, threshold uint8, output string) {
	s.flags = flags
	flags.Uint8VarP(&s.shares, "shares", "n", shares, "number of Shares, 2 to 255")
	flags.Uint8VarP(&s.threshold, "threshold", "k", threshold, "Shares needed for recovery")
	flags.StringVarP(&s.output, "output", "o", output, "directory for the new bundle")
	flags.BoolVar(&s.usb, "usb", false, "prepare a folder for the USB drive of every holder")
	flags.BoolVar(&s.cards, "cards", false, "add pages with QR codes to print")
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
		if s.usb, err = e.confirm("Prepare a folder for the USB drive of every holder?", "yes"); err != nil {
			return err
		}
	}
	if e.interactive && !s.flags.Changed("cards") {
		var err error
		s.cards, err = e.confirm("Add cards with QR codes to print, in case a drive fails?", "yes")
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
