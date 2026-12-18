// Command ssec runs local-first security checks. One subcommand per module.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/stanzinofree/stanzino-security/banlog"
	"github.com/stanzinofree/stanzino-security/finding"
	"github.com/stanzinofree/stanzino-security/internal/f2b"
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
  ssec f2b audit [flags]            fail2ban setup on this host (run as root)
  ssec f2b jail --preset <names>    write jail.d config for common services
  ssec f2b export [flags]           ban history as JSON
  ssec version

Run "ssec <module> -h" for flags.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(exitUsage)
	}
	switch os.Args[1] {
	case "mail":
		os.Exit(runMail(os.Args[2:]))
	case "f2b":
		os.Exit(runF2B(os.Args[2:]))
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
	raw, err := readLimited(path, emlLimit)
	if err != nil && errors.Is(err, errTooLarge) {
		return nil, errors.New("message larger than 25 MB")
	}
	return raw, err
}

var errTooLarge = errors.New("input too large")

// readLimited reads a file, or stdin for "-", refusing more than limit bytes.
func readLimited(path string, limit int64) ([]byte, error) {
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
		return nil, errTooLarge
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
	return exitCode(rpt)
}

func exitCode(rpt *finding.Report) int {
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

const f2bUsage = `Usage:
  ssec f2b audit [--dump FILE|- --target NAME] [--log PATH] [--json | --html] [-v]
  ssec f2b jail --preset defaults,sshd,recidive [--docker] [--firewall nftables|iptables] [--log PATH]
  ssec f2b export [--log /var/log/fail2ban.log] [--since 720h] [--full-ip]

Examples:
  sudo ssec f2b audit
  sudo ssec f2b audit --html > f2b-report.html
  ssh root@host fail2ban-client -d | ssec f2b audit --dump - --target host
  ssec f2b jail --preset defaults,sshd,recidive,nginx-http-auth --docker > ssec.local
  sudo ssec f2b export --since 2160h > bans.json
`

func runF2B(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, f2bUsage)
		return exitUsage
	}
	switch args[0] {
	case "audit":
		return runF2BAudit(args[1:])
	case "jail":
		return runF2BJail(args[1:])
	case "export":
		return runF2BExport(args[1:])
	case "-h", "--help", "help":
		fmt.Print(f2bUsage)
		return exitClean
	}
	fmt.Fprintf(os.Stderr, "unknown f2b command %q\n\n%s", args[0], f2bUsage)
	return exitUsage
}

func runF2BAudit(args []string) int {
	fs := flag.NewFlagSet("f2b audit", flag.ContinueOnError)
	dump := fs.String("dump", "", "read `fail2ban-client -d` output from FILE or - (stdin) instead of this host")
	target := fs.String("target", "", "host name for the report (default: this host)")
	timeout := fs.Duration("timeout", 30*time.Second, "overall timeout")
	logPath := fs.String("log", "", "fail2ban log for ban history (default: the config's logtarget; with --dump, the host log mounted here)")
	html := fs.Bool("html", false, "write a single-page HTML report with ban charts (last 30 days) to stdout")
	out := addOutputFlags(fs)
	fs.Usage = func() { fmt.Fprint(fs.Output(), f2bUsage+"\nFlags:\n"); fs.PrintDefaults() }
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return exitUsage
	}
	opts := f2b.Options{Target: *target, Timeout: *timeout, LogPath: *logPath}
	if *dump != "" {
		raw, err := readLimited(*dump, 16<<20)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ssec f2b:", err)
			return exitUsage
		}
		opts.Dump = bytes.NewReader(raw)
	}
	res, err := f2b.Run(opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ssec f2b:", err)
		return exitUsage
	}
	if *html {
		if err := f2b.WriteHTML(os.Stdout, res); err != nil {
			fmt.Fprintln(os.Stderr, "ssec f2b:", err)
			return exitUsage
		}
		return exitCode(res.Report)
	}
	return out.emit(res.Report)
}

func runF2BJail(args []string) int {
	fs := flag.NewFlagSet("f2b jail", flag.ContinueOnError)
	presets := fs.String("preset", "", "comma-separated: "+strings.Join(f2b.PresetNames(), ", "))
	docker := fs.Bool("docker", false, "services run in Docker with published ports: ban in the FORWARD path")
	firewall := fs.String("firewall", "nftables", "nftables or iptables")
	logPath := fs.String("log", "", "log file for a single preset (default: the preset's own)")
	fs.Usage = func() { fmt.Fprint(fs.Output(), f2bUsage+"\nFlags:\n"); fs.PrintDefaults() }
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || *presets == "" {
		fs.Usage()
		return exitUsage
	}
	err := f2b.WriteJails(os.Stdout, f2b.JailOptions{
		Presets: strings.Split(*presets, ","), Docker: *docker, Firewall: *firewall, LogPath: *logPath,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "ssec f2b:", err)
		return exitUsage
	}
	return exitClean
}

func runF2BExport(args []string) int {
	fs := flag.NewFlagSet("f2b export", flag.ContinueOnError)
	logPath := fs.String("log", "/var/log/fail2ban.log", "fail2ban log; rotations (.1, .2.gz…) are read too")
	since := fs.Duration("since", 30*24*time.Hour, "how far back")
	fullIP := fs.Bool("full-ip", false, "keep full addresses (personal data: default masks to /24 and /48)")
	target := fs.String("target", "", "host name for the export (default: this host)")
	fs.Usage = func() { fmt.Fprint(fs.Output(), f2bUsage+"\nFlags:\n"); fs.PrintDefaults() }
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return exitUsage
	}
	to := time.Now()
	events, err := banlog.ReadFiles(*logPath, to.Add(-*since), time.Local)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ssec f2b:", err)
		return exitUsage
	}
	if !*fullIP {
		for i := range events {
			events[i].IP = banlog.Mask(events[i].IP)
		}
	}
	host := *target
	if host == "" {
		host, _ = os.Hostname()
	}
	exp := banlog.Export{Schema: banlog.SchemaVersion, Host: host, From: to.Add(-*since).UTC(), To: to.UTC(), Masked: !*fullIP, Events: events}
	if exp.Events == nil {
		exp.Events = []banlog.Event{}
	}
	if err := exp.Write(os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "ssec f2b:", err)
		return exitUsage
	}
	return exitClean
}
