package f2b

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stanzinofree/stanzino-security/banlog"
	"github.com/stanzinofree/stanzino-security/finding"
)

// testdata/dump.txt is real `fail2ban-client -d` output (fail2ban 1.0.2,
// Debian bookworm) for a jail.local with sshd (dummy action), nginx-http-auth
// (nftables, default input hook), npm-docker (nftables, forward hook),
// recidive (iptables-allports) and ignoreip 198.51.0.0/16.
func loadDump(t *testing.T) *Config {
	t.Helper()
	f, err := os.Open("testdata/dump.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cfg, err := ParseDump(f)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestParseDump(t *testing.T) {
	cfg := loadDump(t)
	if got := cfg.Global["logtarget"]; got != "/var/log/fail2ban.log" {
		t.Errorf("logtarget = %q", got)
	}
	hooks := map[string]string{}
	for _, j := range cfg.Jails {
		if !j.Started {
			t.Errorf("%s not started", j.Name)
		}
		for _, a := range j.Actions {
			hooks[j.Name] = a.Hook
		}
	}
	want := map[string]string{"sshd": "", "nginx-http-auth": "input", "npm-docker": "forward", "recidive": "input"}
	for jail, hook := range want {
		if hooks[jail] != hook {
			t.Errorf("%s hook = %q, want %q", jail, hooks[jail], hook)
		}
	}
	sshd := cfg.jail("sshd")
	if sshd.Settings["maxretry"] != "3" || sshd.Settings["bantime.increment"] != "True" || len(sshd.IgnoreIP) != 3 {
		t.Errorf("sshd settings = %v, ignoreip %v", sshd.Settings, sshd.IgnoreIP)
	}
}

func TestParsePyList(t *testing.T) {
	l, err := parsePyList(`['set', 'j', "it's", [['k', 'a\nb\\c']], 3, True]`)
	if err != nil {
		t.Fatal(err)
	}
	if l[2] != "it's" || l[4] != "3" || l[5] != "True" {
		t.Errorf("scalars = %#v", l)
	}
	if v := l[3].([]any)[0].([]any)[1]; v != "a\nb\\c" {
		t.Errorf("escape = %q", v)
	}
	for _, bad := range []string{`['a'`, `['a]`, `[,]`} {
		if _, err := parsePyList(bad); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
}

func TestAnalyze(t *testing.T) {
	f, err := os.Open("../../banlog/testdata/fail2ban.log")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	bans, err := banlog.Parse(f, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	no := false
	got := map[string]finding.Finding{}
	for _, f := range Analyze(Snapshot{
		Config: loadDump(t), Running: []string{"sshd", "npm-docker", "recidive"},
		DockerPorts: []int{443}, SSHD: &no, Bans: bans, BansKnown: true, Now: bans[len(bans)-1].Time,
	}) {
		got[f.ID] = f
	}
	want := map[string]finding.Severity{
		"f2b.service.jails":       finding.SevInfo,
		"f2b.ssh.jail":            finding.SevOK,
		"f2b.recidive.enabled":    finding.SevOK,
		"f2b.jail.bantime-short":  finding.SevOK,
		"f2b.jail.no-increment":   finding.SevOK,
		"f2b.jail.ignoreip-broad": finding.SevMedium,
		"f2b.jail.not-running":    finding.SevMedium,
		"f2b.docker.input-chain":  finding.SevHigh,
		"f2b.ban.private-ip":      finding.SevHigh,
		"f2b.ban.summary":         finding.SevInfo,
	}
	for id, sev := range want {
		if got[id].Severity != sev {
			t.Errorf("%s = %q, want %q", id, got[id].Severity, sev)
		}
	}
	ev := strings.Join(got["f2b.docker.input-chain"].Evidence, "|")
	if !strings.Contains(ev, "nginx-http-auth") || !strings.Contains(ev, "recidive") || strings.Contains(ev, "npm-docker") {
		t.Errorf("docker evidence = %s", ev)
	}
	if ev := strings.Join(got["f2b.ban.private-ip"].Evidence, "|"); ev != "sshd: 172.17.0.0/24 ×1" {
		t.Errorf("private-ip evidence = %s", ev)
	}
}

func TestNoJails(t *testing.T) {
	out := Analyze(Snapshot{Config: &Config{}})
	if len(out) != 1 || out[0].ID != "f2b.service.no-jails" || out[0].Severity != finding.SevHigh {
		t.Errorf("got %+v", out)
	}
}

func TestParseDuration(t *testing.T) {
	cases := map[string]time.Duration{"600": 10 * time.Minute, "10m": 10 * time.Minute, "1h30m": 90 * time.Minute, "1w": 7 * 24 * time.Hour, "-1": -time.Second}
	for in, want := range cases {
		if got, ok := parseDuration(in); !ok || got != want {
			t.Errorf("parseDuration(%q) = %v %v, want %v", in, got, ok, want)
		}
	}
	if _, ok := parseDuration("10 parsecs"); ok {
		t.Error("unknown unit accepted")
	}
}

func TestPortsAndRanges(t *testing.T) {
	got := parseDockerPorts("0.0.0.0:443->443/tcp, [::]:443->443/tcp, 127.0.0.1:5432->5432/tcp\n0.0.0.0:8080->80/tcp")
	if len(got) != 2 || got[0] != 443 || got[1] != 8080 {
		t.Errorf("parseDockerPorts = %v", got)
	}
	if _, hit := overlap("ssh", []int{443}); hit {
		t.Error("ssh overlaps 443")
	}
	if p, hit := overlap("8000:9000", []int{443, 8080}); !hit || p != 8080 {
		t.Error("range miss")
	}
	if broadPublic("10.0.0.0/8") || !broadPublic("198.51.0.0/16") || broadPublic("203.0.113.0/24") || !broadPublic("0.0.0.0/0") {
		t.Error("broadPublic")
	}
}

// The container path: config piped in, host log mounted, no host commands.
func TestRunFromDump(t *testing.T) {
	dump := func() *os.File {
		f, err := os.Open("testdata/dump.txt")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	if _, err := Run(Options{Dump: dump(), Timeout: time.Second}); err == nil {
		t.Error("--dump without --target must fail")
	}
	res, err := Run(Options{Dump: dump(), Target: "host.example.com", LogPath: "../../banlog/testdata/fail2ban.log", Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if res.Report.Target != "host.example.com" || len(res.Bans) != 0 && res.Bans[0].Jail != "sshd" {
		t.Errorf("target %q bans %v", res.Report.Target, res.Bans)
	}
	var partial string
	for _, f := range res.Report.Findings {
		if f.ID == "f2b.audit.partial" {
			partial = strings.Join(f.Evidence, "|")
		}
	}
	if !strings.Contains(partial, "Docker-published ports") || strings.Contains(partial, "ban history") {
		t.Errorf("partial = %q", partial)
	}
}
