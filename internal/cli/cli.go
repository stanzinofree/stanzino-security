// Package cli holds what every ssec-* binary shares: exit codes, output
// flags and bounded input reads.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/stanzinofree/stanzino-security/finding"
)

const (
	ExitClean = 0 // no high findings
	ExitHigh  = 1 // at least one high finding
	ExitUsage = 2 // bad arguments or runtime error
)

// ErrTooLarge is returned by ReadLimited when the input exceeds its limit.
var ErrTooLarge = errors.New("input too large")

// ReadLimited reads a file, or stdin for "-", refusing more than limit bytes.
func ReadLimited(path string, limit int64) ([]byte, error) {
	var r io.Reader = os.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, ErrTooLarge
	}
	return raw, nil
}

// Output holds the --json and -v flags.
type Output struct{ json, verbose *bool }

func AddOutputFlags(fs *flag.FlagSet) Output {
	return Output{
		json:    fs.Bool("json", false, "write the JSON report to stdout"),
		verbose: fs.Bool("v", false, "show passed checks, details, fixes and evidence"),
	}
}

// Emit writes the report as text or JSON and returns the exit code.
func (o Output) Emit(prog string, rpt *finding.Report) int {
	if *o.json {
		if err := rpt.Write(os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, prog+":", err)
			return ExitUsage
		}
	} else {
		rpt.WriteText(os.Stdout, colorOK(), *o.verbose)
	}
	return ExitCode(rpt)
}

func ExitCode(rpt *finding.Report) int {
	if rpt.Counts()[finding.SevHigh] > 0 {
		return ExitHigh
	}
	return ExitClean
}

func colorOK() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	st, err := os.Stdout.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
