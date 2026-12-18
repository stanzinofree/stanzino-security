// Package f2b audits a fail2ban setup. It only reads: config through
// `fail2ban-client -d`, state through `fail2ban-client status`, published
// ports through `docker ps`, history through fail2ban's log.
package f2b

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/stanzinofree/stanzino-security/banlog"
	"github.com/stanzinofree/stanzino-security/finding"
)

type Options struct {
	// Dump is `fail2ban-client -d` output from elsewhere (e.g. piped over
	// SSH). When set, only config checks run: host state is not this host's.
	Dump    io.Reader
	Target  string
	Timeout time.Duration
	// LogPath overrides the config's logtarget for ban history, e.g. the
	// host log mounted into a container. With Dump, history is read only
	// when LogPath is set.
	LogPath string
}

// banWindow is what the HTML report charts; the checks judge the last 7 days.
const banWindow = 30 * 24 * time.Hour

// Result is one audit: the findings, plus the ban events behind the charts.
type Result struct {
	Report *finding.Report
	Bans   []banlog.Event // nil when the history was not readable
	Now    time.Time
}

func Run(o Options) (*Result, error) {
	ctx, cancel := context.WithTimeout(context.Background(), o.Timeout)
	defer cancel()
	target := o.Target
	if target == "" && o.Dump != nil {
		return nil, errors.New("--target is required with --dump: this host is not the audited one")
	}
	if target == "" {
		target, _ = os.Hostname()
	}
	var snap Snapshot
	var skipped []string
	var err error
	if o.Dump != nil {
		snap.Config, err = ParseDump(o.Dump)
		skipped = append(skipped, "running jails, Docker-published ports, sshd presence: config read from --dump, host not inspected")
		if err == nil {
			if o.LogPath != "" {
				skipped = append(skipped, readBans(&snap, o.LogPath)...)
			} else {
				skipped = append(skipped, "ban history: pass --log with the host's fail2ban.log")
			}
		}
	} else {
		snap, skipped, err = collect(ctx, o.LogPath)
	}
	if err != nil {
		return nil, err
	}
	snap.Now = time.Now()
	rpt := finding.New("f2b", target)
	for _, f := range Analyze(snap) {
		rpt.Add(f)
	}
	if len(skipped) > 0 {
		rpt.Add(finding.Finding{ID: "f2b.audit.partial", Severity: finding.SevInfo,
			Title: "Some checks were skipped", Evidence: skipped, Refs: []string{refJail}})
	}
	return &Result{Report: rpt, Bans: snap.Bans, Now: snap.Now}, nil
}

func collect(ctx context.Context, logOverride string) (Snapshot, []string, error) {
	var s Snapshot
	var skipped []string
	dump, err := output(exec.CommandContext(ctx, "fail2ban-client", "-d"))
	if err != nil {
		return s, nil, errors.New("fail2ban-client -d failed (is fail2ban installed?): " + err.Error())
	}
	if s.Config, err = ParseDump(bytes.NewReader(dump)); err != nil {
		return s, nil, err
	}
	if out, err := output(exec.CommandContext(ctx, "fail2ban-client", "status")); err == nil {
		s.Running = parseJailList(string(out))
	} else {
		skipped = append(skipped, "running jails: fail2ban-client status needs root and a running server")
	}
	if ports, err := dockerPorts(ctx); err == nil {
		s.DockerPorts = ports
	} else {
		skipped = append(skipped, "Docker-published ports: docker ps unavailable ("+firstLine(err.Error())+"); if containers publish ports, bans may not reach them")
	}
	_, err = os.Stat("/usr/sbin/sshd")
	hasSSHD := err == nil
	s.SSHD = &hasSSHD

	logPath := s.Config.Global["logtarget"]
	if logOverride != "" {
		logPath = logOverride
	}
	if !strings.HasPrefix(logPath, "/") {
		skipped = append(skipped, "ban history: logtarget is "+logPath+", not a file")
		return s, skipped, nil
	}
	return s, append(skipped, readBans(&s, logPath)...), nil
}

// readBans loads ban history into s; it returns why it could not, if so.
func readBans(s *Snapshot, path string) []string {
	bans, err := banlog.ReadFiles(path, time.Now().Add(-banWindow), time.Local)
	if err != nil {
		return []string{"ban history: " + err.Error()}
	}
	s.Bans, s.BansKnown = bans, true
	return nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// output runs a fixed command (callers pass literals only) and returns
// stdout, or stderr as the error text.
func output(cmd *exec.Cmd) ([]byte, error) {
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil && stderr.Len() > 0 {
		return nil, errors.New(strings.TrimSpace(stderr.String()))
	}
	return out, err
}

// "`- Jail list:	nginx-http-auth, npm-docker, recidive, sshd"
func parseJailList(status string) []string {
	out := []string{}
	for _, l := range strings.Split(status, "\n") {
		if _, list, ok := strings.Cut(l, "Jail list:"); ok {
			for _, j := range strings.Split(list, ",") {
				if j = strings.TrimSpace(j); j != "" {
					out = append(out, j)
				}
			}
		}
	}
	return out
}

// "0.0.0.0:443->443/tcp, [::]:443->443/tcp, 127.0.0.1:5432->5432/tcp"
var publishedPort = regexp.MustCompile(`(\S+):(\d+)->`)

func dockerPorts(ctx context.Context) ([]int, error) {
	out, err := output(exec.CommandContext(ctx, "docker", "ps", "--format", "{{.Ports}}"))
	if err != nil {
		return nil, err
	}
	return parseDockerPorts(string(out)), nil
}

// parseDockerPorts keeps ports reachable from outside: a port bound to
// loopback is not exposed, so a ban on it would not matter.
func parseDockerPorts(s string) []int {
	seen := map[int]bool{}
	out := []int{}
	for _, m := range publishedPort.FindAllStringSubmatch(s, -1) {
		host := strings.TrimLeft(m[1], ", ")
		if strings.HasPrefix(host, "127.") || host == "[::1]" {
			continue
		}
		if p, err := strconv.Atoi(m[2]); err == nil && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}
