// Command ssec runs local-first security checks. One subcommand per module.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/stanzinofree/stanzino-security/finding"
	"github.com/stanzinofree/stanzino-security/internal/mail"
	"github.com/stanzinofree/stanzino-security/internal/mail/dns"
)

var version = "dev" // set by -ldflags "-X main.version=..."

const (
	exitClean = 0 // no high findings
	exitHigh  = 1 // at least one high finding
	exitUsage = 2 // bad arguments or runtime error
)

const usage = `ssec - local-first security checks

Usage:
  ssec mail [flags] <domain>        email DNS posture of a domain
  ssec mail [flags] --eml <file|->  plus message checks on a raw email
  ssec version

Run "ssec mail -h" for flags.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(exitUsage)
	}
	switch os.Args[1] {
	case "mail":
		os.Exit(runMail(os.Args[2:]))
	case "version", "--version":
		fmt.Println(version)
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown module %q\n\n%s", os.Args[1], usage)
		os.Exit(exitUsage)
	}
}

func runMail(args []string) int {
	fs := flag.NewFlagSet("mail", flag.ContinueOnError)
	emlPath := fs.String("eml", "", `raw email file, or "-" for stdin`)
	online := fs.Bool("online", false, "allow third-party lookups: CT logs (crt.sh, certspotter), RDAP, DNSBL")
	timeout := fs.Duration("timeout", 8*time.Second, "per-query DNS timeout")
	dnsMode := fs.String("dns", "auto", "resolver: auto (UDP, then DoH), udp, doh")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), "Usage: ssec mail [flags] [domain]\n\nExample:\n  ssec mail example.com\n  ssec mail --eml message.eml --json > report.json\n\nFlags:\n")
		fs.PrintDefaults()
	}
	out := addOutputFlags(fs)
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	mode, ok := map[string]dns.Mode{"auto": dns.ModeAuto, "udp": dns.ModeUDP, "doh": dns.ModeDoH}[*dnsMode]
	if !ok || fs.NArg() > 1 || (fs.NArg() == 0 && *emlPath == "") {
		fs.Usage()
		return exitUsage
	}
	raw, err := readEML(*emlPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ssec mail:", err)
		return exitUsage
	}
	rpt, err := mail.Run(mail.Options{Domain: fs.Arg(0), EML: raw, Online: *online, Timeout: *timeout, DNSMode: mode})
	if err != nil {
		fmt.Fprintln(os.Stderr, "ssec mail:", err)
		return exitUsage
	}
	return out.emit(rpt)
}

// emlLimit caps stdin/file reads: a raw message above 25 MB is not an email
// any MTA would accept.
const emlLimit = 25 << 20

func readEML(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	var r io.Reader = os.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	raw, err := io.ReadAll(io.LimitReader(r, emlLimit+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > emlLimit {
		return nil, errors.New("message larger than 25 MB")
	}
	return raw, nil
}

type output struct{ json, verbose *bool }

func addOutputFlags(fs *flag.FlagSet) output {
	return output{
		json:    fs.Bool("json", false, "write the JSON report to stdout"),
		verbose: fs.Bool("v", false, "show passed checks, details, fixes and evidence"),
	}
}

func (o output) emit(rpt *finding.Report) int {
	if *o.json {
		if err := rpt.Write(os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "ssec:", err)
			return exitUsage
		}
	} else {
		rpt.WriteText(os.Stdout, colorOK(), *o.verbose)
	}
	if rpt.Counts()[finding.SevHigh] > 0 {
		return exitHigh
	}
	return exitClean
}

func colorOK() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	st, err := os.Stdout.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
