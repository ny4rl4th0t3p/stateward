package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ny4rl4th0t3p/stateward/verify"
)

// progressUI renders the verify walk's live progress. On a terminal it draws a
// single self-updating line (carriage-return, no scroll) with a bar, percent,
// counts, rate and ETA, and erases that line when finish() is called so the
// clean result prints with no progress clutter above it. When output is NOT a
// terminal (piped, nohup, CI) it falls back to periodic newline log lines so
// captured logs stay readable. Zero dependencies: the terminal check is a
// stdlib character-device test.
type progressUI struct {
	w     io.Writer
	tty   bool
	start time.Time
}

func newProgressUI(w io.Writer) *progressUI {
	return &progressUI{w: w, tty: isTerminal(w), start: time.Now()}
}

// update is the verify.Options.Progress callback (called on the heartbeat timer).
func (p *progressUI) update(s verify.Stats) {
	line := p.render(s)
	if p.tty {
		// \r returns to column 0; \033[K clears to end of line so a shorter line
		// does not leave stale characters from a previous longer one.
		fmt.Fprintf(p.w, "\r\033[K%s", line)
	} else {
		fmt.Fprintln(p.w, line)
	}
}

// finish clears the in-place line (TTY only) so the caller's result output is not
// preceded by a dangling progress line. No-op off a terminal.
func (p *progressUI) finish() {
	if p.tty {
		fmt.Fprint(p.w, "\r\033[K")
	}
}

// render builds the one-line status. With a known total it draws a bar + percent
// + ETA; without one it shows counts + rate only.
func (p *progressUI) render(s verify.Stats) string {
	el := time.Since(p.start)
	var rate float64
	if el.Seconds() > 0 {
		rate = float64(s.Nodes) / el.Seconds()
	}
	if s.Total > 0 {
		frac := float64(s.Nodes) / float64(s.Total)
		if frac > 1 {
			frac = 1
		}
		var eta time.Duration
		if frac > 0 {
			eta = time.Duration(float64(el) * (1 - frac) / frac)
		}
		return fmt.Sprintf("verifying %s %3.0f%%  %s/%s nodes  %s/s  ETA %s",
			bar(frac, 24), frac*100, human(s.Nodes), human(s.Total), human(int64(rate)), eta.Round(time.Second))
	}
	return fmt.Sprintf("verifying  %s nodes  %s leaves  %s  %s/s",
		human(s.Nodes), human(s.Leaves), el.Round(time.Second), human(int64(rate)))
}

// bar renders a [████░░░░] progress bar of the given width for a fraction 0..1.
func bar(frac float64, width int) string {
	filled := int(frac * float64(width))
	if filled > width {
		filled = width
	}
	return "[" + strings.Repeat("█", filled) + strings.Repeat("░", width-filled) + "]"
}

// human abbreviates large counts for a tidy single line (1555723 -> "1.56M").
func human(n int64) string {
	switch {
	case n >= 1_000_000_000:
		return fmt.Sprintf("%.2fB", float64(n)/1e9)
	case n >= 1_000_000:
		return fmt.Sprintf("%.2fM", float64(n)/1e6)
	case n >= 1_000:
		return fmt.Sprintf("%.1fk", float64(n)/1e3)
	}
	return fmt.Sprintf("%d", n)
}

// isTerminal reports whether w is a character device (a terminal). Stdlib-only —
// avoids a golang.org/x/term dependency for what is a cosmetic check. On the
// Linux/macOS operators run this on, a TTY is a character device; when w is not
// an *os.File (a buffer, a pipe wrapper) it is treated as non-terminal.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// startupLine prints an immediate "we've started" line before the (potentially
// very long) walk begins, so the user sees activity instantly. version 0 prints
// as "latest".
func startupLine(w io.Writer, action, store string, version int64, workers int) {
	ver := "latest"
	if version != 0 {
		ver = fmt.Sprintf("%d", version)
	}
	fmt.Fprintf(w, "%s store %q at version %s with %d worker(s) — this can take minutes to hours on large stores…\n",
		action, store, ver, workers)
}
