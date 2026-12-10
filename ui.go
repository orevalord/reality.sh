package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/term"
)

const (
	ansiReset   = "\033[0m"
	ansiBold    = "\033[1m"
	ansiDim     = "\033[2m"
	ansiRed     = "\033[31m"
	ansiGreen   = "\033[32m"
	ansiYellow  = "\033[33m"
	ansiBlue    = "\033[34m"
	ansiMagenta = "\033[35m"
	ansiCyan    = "\033[36m"
	ansiWhite   = "\033[97m"
)

// UI renders the banner, sections, progress, and the final table. One UI is
// created for stderr (messages and progress) and another for stdout (table).
type UI struct {
	out   io.Writer
	tty   bool
	color bool
	utf8  bool
	sym   symbols
}

type symbols struct {
	ok      string
	err     string
	warn    string
	info    string
	step    string
	rule    string
	boxTL   string
	boxTR   string
	boxBL   string
	boxBR   string
	boxV    string
	spinner []string
}

func newUI(file *os.File) *UI {
	ui := &UI{
		out:  file,
		tty:  term.IsTerminal(int(file.Fd())) && os.Getenv("TERM") != "dumb",
		utf8: utf8Enabled(),
	}
	ui.color = ui.tty && os.Getenv("NO_COLOR") == ""
	if ui.utf8 {
		ui.sym = utf8Symbols()
	} else {
		ui.sym = asciiSymbols()
	}
	return ui
}

func utf8Enabled() bool {
	for _, key := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		value := strings.ToLower(os.Getenv(key))
		if strings.Contains(value, "utf-8") || strings.Contains(value, "utf8") {
			return true
		}
	}
	return os.Getenv("WT_SESSION") != "" ||
		strings.Contains(strings.ToLower(os.Getenv("TERM")), "xterm")
}

func utf8Symbols() symbols {
	return symbols{
		ok:      "✓",
		err:     "✗",
		warn:    "!",
		info:    "•",
		step:    "▸",
		rule:    "─",
		boxTL:   "╭",
		boxTR:   "╮",
		boxBL:   "╰",
		boxBR:   "╯",
		boxV:    "│",
		spinner: []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"},
	}
}

func asciiSymbols() symbols {
	return symbols{
		ok:      "+",
		err:     "x",
		warn:    "!",
		info:    "*",
		step:    ">",
		rule:    "-",
		boxTL:   "+",
		boxTR:   "+",
		boxBL:   "+",
		boxBR:   "+",
		boxV:    "|",
		spinner: []string{"-", "\\", "|", "/"},
	}
}

func (u *UI) colorize(text, code string) string {
	if !u.color || code == "" {
		return text
	}
	return code + text + ansiReset
}

func (u *UI) Banner(title, subtitle string) {
	width := 66
	border := strings.Repeat(u.sym.rule, width)
	fmt.Fprintf(u.out, "\n%s\n", u.colorize(u.sym.boxTL+border+u.sym.boxTR, ansiCyan))
	fmt.Fprintf(u.out, "%s  %s  %s\n",
		u.colorize(u.sym.boxV, ansiCyan),
		u.colorize(title, ansiBold),
		u.colorize(subtitle, ansiDim))
	fmt.Fprintf(u.out, "%s\n", u.colorize(u.sym.boxBL+border+u.sym.boxBR, ansiCyan))
}

func (u *UI) Section(title string) {
	fmt.Fprintf(u.out, "\n%s %s\n", u.colorize(u.sym.step, ansiBold+ansiBlue), u.colorize(title, ansiBold))
	u.HR(70)
}

func (u *UI) HR(width int) {
	fmt.Fprintln(u.out, u.colorize(strings.Repeat(u.sym.rule, width), ansiDim))
}

func (u *UI) KV(label, value string) {
	pad := 22 - utf8.RuneCountInString(label)
	if pad < 1 {
		pad = 1
	}
	fmt.Fprintf(u.out, "  %s%s%s\n", u.colorize(label, ansiDim), strings.Repeat(" ", pad), value)
}

func (u *UI) OK(format string, args ...any) {
	u.line(u.sym.ok, ansiGreen, format, args...)
}

func (u *UI) Info(format string, args ...any) {
	u.line(u.sym.info, ansiCyan, format, args...)
}

func (u *UI) Warn(format string, args ...any) {
	u.line(u.sym.warn, ansiYellow, format, args...)
}

func (u *UI) Err(format string, args ...any) {
	u.line(u.sym.err, ansiRed, format, args...)
}

func (u *UI) line(symbol, color, format string, args ...any) {
	fmt.Fprintf(u.out, "  %s %s\n", u.colorize(symbol, color+ansiBold), fmt.Sprintf(format, args...))
}

func (u *UI) ellipsis() string {
	if u.utf8 {
		return "…"
	}
	return "..."
}

// Spinner animates progress on a terminal. On a non-terminal it does nothing;
// the caller prints plain progress lines instead.
type Spinner struct {
	ui      *UI
	message func() string
	stop    chan struct{}
	done    chan struct{}
	active  bool
}

func (u *UI) NewSpinner(message func() string) *Spinner {
	return &Spinner{ui: u, message: message}
}

func (s *Spinner) Start() {
	if !s.ui.tty {
		return
	}
	s.active = true
	s.stop = make(chan struct{})
	s.done = make(chan struct{})
	fmt.Fprint(s.ui.out, "\033[?25l")

	go func() {
		defer close(s.done)
		frames := s.ui.sym.spinner
		index := 0
		for {
			select {
			case <-s.stop:
				fmt.Fprintf(s.ui.out, "\r\033[K")
				return
			default:
				frame := frames[index%len(frames)]
				fmt.Fprintf(s.ui.out, "\r  %s %s", s.ui.colorize(frame, ansiCyan+ansiBold), s.message())
				index++
				time.Sleep(80 * time.Millisecond)
			}
		}
	}()
}

func (s *Spinner) Stop() {
	if !s.active {
		return
	}
	close(s.stop)
	<-s.done
	fmt.Fprint(s.ui.out, "\033[?25h")
	s.active = false
}
