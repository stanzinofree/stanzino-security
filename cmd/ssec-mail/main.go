// Command ssec-mail checks the email security posture of a domain and,
// optionally, of a raw message.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/stanzinofree/stanzino-security/internal/cli"
	"github.com/stanzinofree/stanzino-security/internal/mail"
	"github.com/stanzinofree/stanzino-security/internal/mail/dns"
)

var version = "dev" // set by -ldflags "-X main.version=..."

const prog = "ssec-mail"

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	emlPath := fs.String("eml", "", `raw email file, or "-" for stdin`)
	online := fs.Bool("online", false, "allow third-party lookups: CT logs (crt.sh, certspotter), RDAP, DNSBL")
	timeout := fs.Duration("timeout", 8*time.Second, "per-query DNS timeout")
	dnsMode := fs.String("dns", "auto", "resolver: auto (UDP, then DoH), udp, doh")
	showVersion := fs.Bool("version", false, "print the version and exit")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), "Usage: ssec-mail [flags] [domain]\n\nExample:\n  ssec-mail example.com\n  ssec-mail --eml message.eml --json > report.json\n\nFlags:\n")
		fs.PrintDefaults()
	}
	out := cli.AddOutputFlags(fs)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return cli.ExitClean
		}
		return cli.ExitUsage
	}
	if *showVersion {
		fmt.Println(version)
		return cli.ExitClean
	}

	mode, ok := map[string]dns.Mode{"auto": dns.ModeAuto, "udp": dns.ModeUDP, "doh": dns.ModeDoH}[*dnsMode]
	if !ok || fs.NArg() > 1 || (fs.NArg() == 0 && *emlPath == "") {
		fs.Usage()
		return cli.ExitUsage
	}
	raw, err := readEML(*emlPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, prog+":", err)
		return cli.ExitUsage
	}
	rpt, err := mail.Run(mail.Options{Domain: fs.Arg(0), EML: raw, Online: *online, Timeout: *timeout, DNSMode: mode})
	if err != nil {
		fmt.Fprintln(os.Stderr, prog+":", err)
		return cli.ExitUsage
	}
	return out.Emit(prog, rpt)
}

// emlLimit caps stdin/file reads: a raw message above 25 MB is not an email
// any MTA would accept.
const emlLimit = 25 << 20

func readEML(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := cli.ReadLimited(path, emlLimit)
	if errors.Is(err, cli.ErrTooLarge) {
		return nil, errors.New("message larger than 25 MB")
	}
	return raw, err
}
