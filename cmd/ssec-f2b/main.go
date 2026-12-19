// Command ssec-f2b audits a fail2ban setup, writes jail config for common
// services and exports ban history.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/stanzinofree/stanzino-security/banlog"
	"github.com/stanzinofree/stanzino-security/internal/cli"
	"github.com/stanzinofree/stanzino-security/internal/f2b"
)

var version = "dev" // set by -ldflags "-X main.version=..."

const prog = "ssec-f2b"

const usage = `ssec-f2b - fail2ban audit, jail writer and ban history

Usage:
  ssec-f2b audit [--dump FILE|- --target NAME] [--log PATH] [--json | --html] [-v]
  ssec-f2b jail --preset defaults,sshd,recidive [--docker] [--firewall nftables|iptables] [--log PATH]
  ssec-f2b export [--log /var/log/fail2ban.log] [--since 720h] [--full-ip]
  ssec-f2b version

Examples:
  sudo ssec-f2b audit
  sudo ssec-f2b audit --html > f2b-report.html
  ssh root@host fail2ban-client -d | ssec-f2b audit --dump - --target host
  ssec-f2b jail --preset defaults,sshd,recidive,nginx-http-auth --docker > ssec.local
  sudo ssec-f2b export --since 2160h > bans.json
`

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return cli.ExitUsage
	}
	switch args[0] {
	case "audit":
		return runAudit(args[1:])
	case "jail":
		return runJail(args[1:])
	case "export":
		return runExport(args[1:])
	case "version", "--version":
		fmt.Println(version)
		return cli.ExitClean
	case "-h", "--help", "help":
		fmt.Print(usage)
		return cli.ExitClean
	}
	fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", args[0], usage)
	return cli.ExitUsage
}

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(prog+" "+name, flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), usage+"\nFlags:\n"); fs.PrintDefaults() }
	return fs
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, prog+":", err)
	return cli.ExitUsage
}

func runAudit(args []string) int {
	fs := newFlags("audit")
	dump := fs.String("dump", "", "read `fail2ban-client -d` output from FILE or - (stdin) instead of this host")
	target := fs.String("target", "", "host name for the report (default: this host)")
	timeout := fs.Duration("timeout", 30*time.Second, "overall timeout")
	logPath := fs.String("log", "", "fail2ban log for ban history (default: the config's logtarget; with --dump, the host log mounted here)")
	html := fs.Bool("html", false, "write a single-page HTML report with ban charts (last 30 days) to stdout")
	out := cli.AddOutputFlags(fs)
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return cli.ExitUsage
	}
	opts := f2b.Options{Target: *target, Timeout: *timeout, LogPath: *logPath}
	if *dump != "" {
		raw, err := cli.ReadLimited(*dump, 16<<20)
		if err != nil {
			return fail(err)
		}
		opts.Dump = bytes.NewReader(raw)
	}
	res, err := f2b.Run(opts)
	if err != nil {
		return fail(err)
	}
	if *html {
		if err := f2b.WriteHTML(os.Stdout, res); err != nil {
			return fail(err)
		}
		return cli.ExitCode(res.Report)
	}
	return out.Emit(prog, res.Report)
}

func runJail(args []string) int {
	fs := newFlags("jail")
	presets := fs.String("preset", "", "comma-separated: "+strings.Join(f2b.PresetNames(), ", "))
	docker := fs.Bool("docker", false, "services run in Docker with published ports: ban in the FORWARD path")
	firewall := fs.String("firewall", "nftables", "nftables or iptables")
	logPath := fs.String("log", "", "log file for a single preset (default: the preset's own)")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || *presets == "" {
		fs.Usage()
		return cli.ExitUsage
	}
	err := f2b.WriteJails(os.Stdout, f2b.JailOptions{
		Presets: strings.Split(*presets, ","), Docker: *docker, Firewall: *firewall, LogPath: *logPath,
	})
	if err != nil {
		return fail(err)
	}
	return cli.ExitClean
}

func runExport(args []string) int {
	fs := newFlags("export")
	logPath := fs.String("log", "/var/log/fail2ban.log", "fail2ban log; rotations (.1, .2.gz…) are read too")
	since := fs.Duration("since", 30*24*time.Hour, "how far back")
	fullIP := fs.Bool("full-ip", false, "keep full addresses (personal data: default masks to /24 and /48)")
	target := fs.String("target", "", "host name for the export (default: this host)")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return cli.ExitUsage
	}
	to := time.Now()
	events, err := banlog.ReadFiles(*logPath, to.Add(-*since), time.Local)
	if err != nil {
		return fail(err)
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
		return fail(err)
	}
	return cli.ExitClean
}
