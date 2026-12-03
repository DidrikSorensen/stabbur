package setup

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/charmbracelet/x/term"
)

// ErrAborted is returned when the user stops the wizard.
var ErrAborted = errors.New("setup stopped; nothing more was changed")

// UI is a plain line-based prompt. It works over sudo, in any terminal and
// with piped input (which the tests use).
type UI struct {
	in    *bufio.Reader
	out   io.Writer
	color bool
	// secretFD is the terminal to read secrets from without echo (0 if none).
	secretFD uintptr
}

// NewUI returns a UI on the given streams.
func NewUI(in io.Reader, out io.Writer) *UI {
	ui := &UI{in: bufio.NewReader(in), out: out}
	if f, ok := in.(*os.File); ok && term.IsTerminal(f.Fd()) {
		ui.secretFD = f.Fd()
	}
	if f, ok := out.(*os.File); ok && term.IsTerminal(f.Fd()) && os.Getenv("NO_COLOR") == "" {
		ui.color = true
	}
	return ui
}

func (u *UI) paint(code, s string) string {
	if !u.color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

// Step prints a step heading.
func (u *UI) Step(n, total int, title string) {
	fmt.Fprintf(u.out, "\n%s %s\n", u.paint("1;31", fmt.Sprintf("[%d/%d]", n, total)), u.paint("1", title))
}

// Say prints a line.
func (u *UI) Say(format string, args ...any) { fmt.Fprintf(u.out, "  "+format+"\n", args...) }

// OK prints a success line.
func (u *UI) OK(format string, args ...any) {
	fmt.Fprintf(u.out, "  %s %s\n", u.paint("32", "✓"), fmt.Sprintf(format, args...))
}

// Warn prints a warning line.
func (u *UI) Warn(format string, args ...any) {
	fmt.Fprintf(u.out, "  %s %s\n", u.paint("33", "!"), fmt.Sprintf(format, args...))
}

// Block prints preformatted text, indented.
func (u *UI) Block(text string) {
	for l := range strings.SplitSeq(strings.TrimRight(text, "\n"), "\n") {
		fmt.Fprintln(u.out, "    "+u.paint("2", "│")+" "+l)
	}
}

// Raw prints text exactly as given (for copy & paste).
func (u *UI) Raw(text string) { fmt.Fprint(u.out, text) }

func (u *UI) readLine() (string, error) {
	line, err := u.in.ReadString('\n')
	if err != nil && (err != io.EOF || line == "") {
		return "", ErrAborted
	}
	return strings.TrimSpace(line), nil
}

// Ask asks for a value. An empty answer takes def. validate may be nil.
func (u *UI) Ask(question, def string, validate func(string) error) (string, error) {
	for {
		prompt := "  " + question
		if def != "" {
			prompt += " " + u.paint("2", "["+def+"]")
		}
		fmt.Fprint(u.out, prompt+": ")
		ans, err := u.readLine()
		if err != nil {
			return "", err
		}
		if ans == "" {
			ans = def
		}
		if validate != nil {
			if err := validate(ans); err != nil {
				u.Warn("%v", err)
				continue
			}
		}
		return ans, nil
	}
}

// AskInt asks for a number in [lo, hi].
func (u *UI) AskInt(question string, def, lo, hi int) (int, error) {
	s, err := u.Ask(question, strconv.Itoa(def), func(s string) error {
		n, err := strconv.Atoi(s)
		if err != nil || n < lo || n > hi {
			return fmt.Errorf("enter a number from %d to %d", lo, hi)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(s)
}

// Secret asks for a value without echoing it when on a terminal.
func (u *UI) Secret(question string) (string, error) {
	for {
		fmt.Fprint(u.out, "  "+question+": ")
		var ans string
		if u.secretFD != 0 {
			b, err := term.ReadPassword(u.secretFD)
			fmt.Fprintln(u.out)
			if err != nil {
				return "", ErrAborted
			}
			ans = strings.TrimSpace(string(b))
		} else {
			var err error
			if ans, err = u.readLine(); err != nil {
				return "", err
			}
		}
		if ans != "" {
			return ans, nil
		}
		u.Warn("a value is required")
	}
}

// Confirm asks a yes/no question.
func (u *UI) Confirm(question string, def bool) (bool, error) {
	hint := "[Y/n]"
	if !def {
		hint = "[y/N]"
	}
	for {
		fmt.Fprintf(u.out, "  %s %s ", question, u.paint("2", hint))
		ans, err := u.readLine()
		if err != nil {
			return false, err
		}
		switch strings.ToLower(ans) {
		case "":
			return def, nil
		case "y", "yes", "j", "ja":
			return true, nil
		case "n", "no", "nei":
			return false, nil
		}
		u.Warn("answer y or n")
	}
}

// Choose asks the user to pick one option; returns its index.
func (u *UI) Choose(question string, options []string, def int) (int, error) {
	fmt.Fprintln(u.out, "  "+question)
	for i, o := range options {
		fmt.Fprintf(u.out, "    %s %s\n", u.paint("1", fmt.Sprintf("%d)", i+1)), o)
	}
	n, err := u.AskInt("Choice", def+1, 1, len(options))
	return n - 1, err
}
