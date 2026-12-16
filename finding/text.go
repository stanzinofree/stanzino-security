package finding

import (
	"fmt"
	"io"
	"strings"
)

// Glyph and ANSI colour per severity, from DESIGN.md. Glyph + label always
// carry the meaning; colour is decoration that NO_COLOR can drop.
var style = map[Severity]struct{ glyph, ansi string }{
	SevHigh:   {"■", "\033[1;31m"},
	SevMedium: {"▲", "\033[33m"},
	SevLow:    {"●", "\033[36m"},
	SevInfo:   {"○", ""},
	SevOK:     {"✓", "\033[32m"},
}

var order = []Severity{SevHigh, SevMedium, SevLow, SevInfo, SevOK}

// Counts returns findings per severity.
func (r *Report) Counts() map[Severity]int {
	c := map[Severity]int{}
	for _, f := range r.Findings {
		c[f.Severity]++
	}
	return c
}

// WriteText prints a human summary: counts, then findings worst first.
// verbose adds detail, remediation and evidence.
func (r *Report) WriteText(w io.Writer, color, verbose bool) {
	paint := func(s Severity, text string) string {
		if !color || style[s].ansi == "" {
			return text
		}
		return style[s].ansi + text + "\033[0m"
	}
	counts := r.Counts()
	parts := make([]string, 0, len(order))
	for _, s := range order {
		parts = append(parts, paint(s, fmt.Sprintf("%s %d %s", style[s].glyph, counts[s], s)))
	}
	fmt.Fprintf(w, "%s %s · %s\n%s\n\n", r.Module, r.Target, r.ScannedAt.Format("2006-01-02 15:04 MST"), strings.Join(parts, "  "))

	for _, s := range order {
		if s == SevOK && !verbose {
			fmt.Fprintf(w, "%d checks passed (-v to list)\n", counts[s])
			continue
		}
		for _, f := range r.Findings {
			if f.Severity != s {
				continue
			}
			label := fmt.Sprintf("%s %-6s", style[s].glyph, strings.ToUpper(string(s)))
			fmt.Fprintf(w, "%s %s\n         %s\n", paint(s, label), f.Title, f.ID)
			if verbose {
				writeIndented(w, f.Detail)
				writeIndented(w, prefixed("fix: ", f.Remediation))
				for _, e := range f.Evidence {
					writeIndented(w, "> "+e)
				}
			}
		}
	}
}

func prefixed(p, s string) string {
	if s == "" {
		return ""
	}
	return p + s
}

func writeIndented(w io.Writer, s string) {
	if s != "" {
		fmt.Fprintf(w, "         %s\n", s)
	}
}
