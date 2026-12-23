package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"
)

const keyCtrlC = 3

// keyboard reads single bytes, because the line editor could otherwise swallow
// the beginning of a password that is read directly afterwards.
type keyboard struct {
	io.Reader
	io.Writer
	interrupt func()
}

func (k keyboard) Read(p []byte) (int, error) {
	n, err := k.Reader.Read(p[:min(len(p), 1)])
	// While a line is edited, the terminal does not turn Ctrl+C into a signal.
	if n == 1 && p[0] == keyCtrlC {
		k.interrupt()
	}
	return n, err
}

// readPath reads a line from the terminal and completes paths with Tab.
func readPath(prompt string, interrupt func()) (string, error) {
	restore, err := rawInput()
	if err != nil {
		return "", err
	}
	defer restore()

	t := term.NewTerminal(keyboard{os.Stdin, os.Stderr, interrupt}, prompt)
	if width, height, err := term.GetSize(int(os.Stderr.Fd())); err == nil && width > 0 {
		_ = t.SetSize(width, height) // Only affects how long lines wrap.
	}
	t.AutoCompleteCallback = func(line string, pos int, key rune) (string, int, bool) {
		if key != '\t' {
			return "", 0, false
		}
		if pos != len(line) {
			return line, pos, true
		}
		completed, options := completePath(line)
		if completed == line && len(options) > 1 {
			_, _ = io.WriteString(t, listOptions(options))
		}
		return completed, len(completed), true
	}
	line, err := t.ReadLine()
	if err == nil && isPasted(line) {
		hidePasted(len(prompt) + len(line))
		_, _ = fmt.Fprintf(os.Stderr, "%s(%s)\r\n", prompt, pastedName)
	}
	if errors.Is(err, io.EOF) {
		err = errCancelled
	}
	return line, err
}

// hidePasted erases the last input from the screen, because it may be a Share.
func hidePasted(length int) {
	width, _, err := term.GetSize(int(os.Stderr.Fd()))
	if err != nil || width <= 0 {
		width = 80 // The line editor assumes this too.
	}
	_, _ = fmt.Fprintf(os.Stderr, "\x1b[%dA\r\x1b[J", length/width+1)
}

// completePath extends a partly typed path as far as it is unambiguous. It also
// returns the names that fit. Quotes and escapes are removed, because askPath
// does not need them.
func completePath(line string) (string, []string) {
	path := strings.TrimLeft(line, " ")
	if path != "" && (path[0] == '"' || path[0] == '\'') {
		path = strings.TrimSuffix(path[1:], path[:1])
	} else if runtime.GOOS != "windows" && strings.Contains(path, `\`) {
		path = unescape(path)
	}
	if path == "~" {
		return "~/", nil
	}

	separators := "/"
	if runtime.GOOS == "windows" {
		separators = `/\`
	}
	start := strings.LastIndexAny(path, separators) + 1
	folder, typed := path[:start], path[start:]
	lookup := folder
	if home, err := os.UserHomeDir(); err == nil && strings.HasPrefix(folder, "~/") {
		lookup = filepath.Join(home, folder[2:])
	}
	if lookup == "" {
		lookup = "."
	}
	entries, err := os.ReadDir(lookup)
	if err != nil {
		return line, nil
	}

	match := func(fits func(name string) bool) (names []string) {
		for _, entry := range entries {
			name := entry.Name()
			hidden := strings.HasPrefix(name, ".") && !strings.HasPrefix(typed, ".")
			// A name with control characters could disturb the terminal.
			if hidden || !fits(name) || !utf8.ValidString(name) || !printable([]byte(name)) || strings.ContainsAny(name, "\n\t") {
				continue
			}
			if info, err := os.Stat(filepath.Join(lookup, name)); err == nil && info.IsDir() {
				name += string(filepath.Separator)
			}
			names = append(names, name)
		}
		return names
	}
	names := match(func(name string) bool { return strings.HasPrefix(name, typed) })
	if names == nil {
		names = match(func(name string) bool {
			return len(name) >= len(typed) && strings.EqualFold(name[:len(typed)], typed)
		})
	}
	if names == nil {
		return line, nil
	}
	common := names[0]
	for _, name := range names[1:] {
		for !strings.HasPrefix(name, common) {
			_, size := utf8.DecodeLastRuneInString(common)
			common = common[:len(common)-size]
		}
	}
	// Names that differ in case may have less in common than was typed.
	if len(common) < len(typed) {
		return line, names
	}
	if completed := folder + common; completed != path {
		return completed, names
	}
	return line, names
}

func listOptions(names []string) string {
	const limit = 30
	var b strings.Builder
	for _, name := range names[:min(len(names), limit)] {
		b.WriteString("  " + name + "\n")
	}
	if more := len(names) - limit; more > 0 {
		fmt.Fprintf(&b, "  ... and %d more\n", more)
	}
	return b.String()
}
