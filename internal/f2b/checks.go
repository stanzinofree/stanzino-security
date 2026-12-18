package f2b

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/stanzinofree/stanzino-security/banlog"
	"github.com/stanzinofree/stanzino-security/finding"
)

// Snapshot is everything the checks judge. Nil fields mean "not collected"
// (e.g. a dump piped from another host): the related checks are skipped.
type Snapshot struct {
	Config      *Config
	Running     []string       // jails the server reports as running
	DockerPorts []int          // host ports published by Docker
	SSHD        *bool          // an sshd binary exists on the host
	Bans        []banlog.Event // ban events of the last 30 days (HTML charts); checks use the last 7
	BansKnown   bool
	Now         time.Time
}

const (
	refJail   = "jail.conf(5): https://manpages.debian.org/bookworm/fail2ban/jail.conf.5.en.html"
	refDocker = "Docker packet filtering: https://docs.docker.com/engine/network/packet-filtering-firewalls/"
)

// Analyze runs every check that has its data. Each check emits a finding
// even when it passes: an ok is evidence too.
func Analyze(s Snapshot) []finding.Finding {
	var out []finding.Finding
	add := func(f ...finding.Finding) { out = append(out, f...) }
	jails := started(s.Config)
	add(checkService(jails))
	if len(jails) == 0 {
		return out
	}
	if s.SSHD != nil {
		add(checkSSH(jails, *s.SSHD))
	}
	add(checkRecidive(jails))
	add(checkJailSettings(jails)...)
	if s.Running != nil {
		add(checkRunning(jails, s.Running))
	}
	if s.DockerPorts != nil {
		add(checkDockerHook(jails, s.DockerPorts))
	}
	if s.BansKnown {
		add(checkBans(since(s.Bans, s.Now.Add(-checkWindow)))...)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

const checkWindow = 7 * 24 * time.Hour

func since(ev []banlog.Event, from time.Time) []banlog.Event {
	var out []banlog.Event
	for _, e := range ev {
		if !e.Time.Before(from) {
			out = append(out, e)
		}
	}
	return out
}

func started(c *Config) []*Jail {
	var out []*Jail
	if c == nil {
		return nil
	}
	for _, j := range c.Jails {
		if j.Started {
			out = append(out, j)
		}
	}
	return out
}

func checkService(jails []*Jail) finding.Finding {
	if len(jails) == 0 {
		return finding.Finding{ID: "f2b.service.no-jails", Severity: finding.SevHigh,
			Title:       "No fail2ban jail is enabled: nothing is being banned",
			Remediation: "Enable at least the sshd jail: `ssec f2b jail --preset sshd`.",
			Refs:        []string{refJail}}
	}
	var names []string
	for _, j := range jails {
		names = append(names, j.Name)
	}
	return finding.Finding{ID: "f2b.service.jails", Severity: finding.SevInfo,
		Title:    fmt.Sprintf("%d jails enabled", len(jails)),
		Evidence: names, Refs: []string{refJail}}
}

func checkSSH(jails []*Jail, sshd bool) finding.Finding {
	for _, j := range jails {
		if strings.Contains(j.Name, "ssh") {
			return ok("f2b.ssh.jail", "SSH is protected by jail "+j.Name, refJail)
		}
	}
	if !sshd {
		return finding.Finding{ID: "f2b.ssh.jail", Severity: finding.SevInfo, Title: "No sshd on this host: no SSH jail needed", Refs: []string{refJail}}
	}
	return finding.Finding{ID: "f2b.ssh.no-jail", Severity: finding.SevMedium,
		Title:       "sshd is installed but no jail protects it: password guessing is not slowed down",
		Remediation: "Enable the sshd jail: `ssec f2b jail --preset sshd`.",
		Refs:        []string{refJail}}
}

func checkRecidive(jails []*Jail) finding.Finding {
	for _, j := range jails {
		if j.Name == "recidive" {
			return ok("f2b.recidive.enabled", "Repeat offenders get long bans (recidive jail)", refJail)
		}
	}
	return finding.Finding{ID: "f2b.recidive.missing", Severity: finding.SevLow,
		Title:       "No recidive jail: an address banned again and again always comes back after the short ban",
		Remediation: "Enable the recidive jail: `ssec f2b jail --preset recidive`.",
		Refs:        []string{refJail}}
}

// jailRule is one per-jail setting check, reported once with every jail that fails it.
type jailRule struct {
	id, okTitle, title, fix string
	sev                     finding.Severity
	bad                     func(*Jail) (string, bool)
}

var jailRules = []jailRule{
	{id: "bantime-short", sev: finding.SevMedium,
		title:   "Ban time under 10 minutes: attackers resume almost at once",
		okTitle: "Ban times are 10 minutes or more",
		fix:     "Set bantime = 1h (or enable bantime.increment) in [DEFAULT] of jail.local.",
		bad: func(j *Jail) (string, bool) {
			d, ok := parseDuration(j.Settings["bantime"])
			return j.Settings["bantime"], ok && d >= 0 && d < 10*time.Minute
		}},
	{id: "no-increment", sev: finding.SevLow,
		title:   "Ban time does not grow for repeat offenders",
		okTitle: "Ban time grows for repeat offenders (bantime.increment)",
		fix:     "Set bantime.increment = true and bantime.maxtime = 1w in [DEFAULT].",
		bad: func(j *Jail) (string, bool) {
			return "bantime.increment=" + j.Settings["bantime.increment"], j.Settings["bantime.increment"] != "True"
		}},
	{id: "maxretry-high", sev: finding.SevLow,
		title:   "More than 10 attempts allowed before a ban",
		okTitle: "Ban thresholds are 10 attempts or fewer",
		fix:     "Lower maxretry to 5 (3 for sshd).",
		bad: func(j *Jail) (string, bool) {
			n, err := strconv.Atoi(j.Settings["maxretry"])
			return j.Settings["maxretry"], err == nil && n > 10
		}},
	{id: "ignoreip-broad", sev: finding.SevMedium,
		title:   "ignoreip exempts a wide public range: anyone in it is never banned",
		okTitle: "ignoreip exempts only private ranges or narrow public ones",
		fix:     "List single addresses or your own /24 in ignoreip, never a provider's whole range.",
		bad: func(j *Jail) (string, bool) {
			var wide []string
			for _, ip := range j.IgnoreIP {
				if broadPublic(ip) {
					wide = append(wide, ip)
				}
			}
			return strings.Join(wide, " "), len(wide) > 0
		}},
}

func checkJailSettings(jails []*Jail) []finding.Finding {
	var out []finding.Finding
	for _, r := range jailRules {
		var ev []string
		for _, j := range jails {
			if v, bad := r.bad(j); bad {
				ev = append(ev, j.Name+": "+v)
			}
		}
		id := "f2b.jail." + r.id
		if len(ev) == 0 {
			out = append(out, ok(id, r.okTitle, refJail))
			continue
		}
		sev := r.sev
		if r.id == "ignoreip-broad" && anyEverything(jails) {
			sev = finding.SevHigh
		}
		out = append(out, finding.Finding{ID: id, Severity: sev, Title: r.title,
			Remediation: r.fix, Evidence: ev, Refs: []string{refJail}})
	}
	return out
}

func checkRunning(jails []*Jail, running []string) finding.Finding {
	up := map[string]bool{}
	for _, r := range running {
		up[r] = true
	}
	var down []string
	for _, j := range jails {
		if !up[j.Name] {
			down = append(down, j.Name)
		}
	}
	if len(down) == 0 {
		return ok("f2b.jail.running", "Every configured jail is running", refJail)
	}
	return finding.Finding{ID: "f2b.jail.not-running", Severity: finding.SevMedium,
		Title:       "Configured jails are not running: a missing log file or a filter error stopped them",
		Detail:      "fail2ban skips a jail whose log path does not exist or whose filter fails to load, and keeps the others running.",
		Remediation: "Run `fail2ban-client -t` and check /var/log/fail2ban.log for the jail name.",
		Evidence:    down, Refs: []string{refJail}}
}

// checkDockerHook: traffic to a port Docker publishes is DNATed in PREROUTING
// and crosses FORWARD, so a ban rule hooked on INPUT never sees it.
func checkDockerHook(jails []*Jail, published []int) finding.Finding {
	var ev []string
	for _, j := range jails {
		for _, a := range j.Actions {
			if a.Hook != "input" {
				continue
			}
			if p, hit := overlap(a.Ports, published); hit {
				ev = append(ev, fmt.Sprintf("%s: action %s hooks INPUT, port %d is published by Docker", j.Name, a.Name, p))
			}
		}
	}
	if len(ev) == 0 {
		return ok("f2b.docker.forward-chain", "Jails covering Docker-published ports ban in the forward path", refDocker)
	}
	return finding.Finding{ID: "f2b.docker.input-chain", Severity: finding.SevHigh,
		Title:       "Bans do not reach Docker containers: the ban rule sits on INPUT, container traffic goes through FORWARD",
		Detail:      "fail2ban logs the ban and the attacker keeps connecting. Docker DNATs published ports before INPUT is evaluated.",
		Remediation: "nftables: banaction = nftables[type=multiport, chain_hook=forward]. iptables: add chain=DOCKER-USER to the action.",
		Evidence:    ev, Refs: []string{refDocker, refJail}}
}

func checkBans(bans []banlog.Event) []finding.Finding {
	perJail := map[string]int{}
	internal := map[string]int{}
	for _, e := range bans {
		if e.Action != "ban" && e.Action != "restore" {
			continue
		}
		perJail[e.Jail]++
		if a, err := netip.ParseAddr(e.IP); err == nil && isInternal(a.Unmap()) {
			internal[e.Jail+": "+banlog.Mask(e.IP)]++
		}
	}
	summary := finding.Finding{ID: "f2b.ban.summary", Severity: finding.SevInfo,
		Title: fmt.Sprintf("%d bans in the last 7 days", sum(perJail)), Evidence: counts(perJail), Refs: []string{refJail}}
	if sum(perJail) == 0 {
		return []finding.Finding{summary} // nothing banned: nothing to say about which addresses
	}
	if len(internal) == 0 {
		return []finding.Finding{summary, ok("f2b.ban.public-only", "Bans hit public addresses only: logs carry the real client IP", refJail)}
	}
	return []finding.Finding{summary, {ID: "f2b.ban.private-ip", Severity: finding.SevHigh,
		Title:       "fail2ban banned internal addresses: logs see the proxy, not the client",
		Detail:      "A reverse proxy or Docker gateway address in the log means every client shares one IP: one attacker bans everybody, or nobody gets banned.",
		Remediation: "Make the proxy log the client address (X-Forwarded-For / real_ip with a trusted range) and point the filter at that field.",
		Evidence:    counts(internal), Refs: []string{refJail}}}
}

func ok(id, title, ref string) finding.Finding {
	return finding.Finding{ID: id, Severity: finding.SevOK, Title: title, Refs: []string{ref}}
}

func sum(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}
	return n
}

func counts(m map[string]int) []string {
	var out []string
	for k, v := range m {
		out = append(out, fmt.Sprintf("%s ×%d", k, v))
	}
	sort.Strings(out)
	return out
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func isInternal(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || cgnat.Contains(a)
}

// broadPublic: a public range wider than /24 (IPv4) or /48 (IPv6).
func broadPublic(s string) bool {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return false // single address or hostname
	}
	a := p.Addr()
	if isInternal(a) {
		return false
	}
	if a.Is4() {
		return p.Bits() < 24
	}
	return p.Bits() < 48
}

func anyEverything(jails []*Jail) bool {
	for _, j := range jails {
		for _, ip := range j.IgnoreIP {
			if p, err := netip.ParsePrefix(ip); err == nil && p.Bits() == 0 {
				return true
			}
		}
	}
	return false
}

var serviceNames = map[string]int{"ssh": 22, "smtp": 25, "http": 80, "pop3": 110, "imap": 143, "https": 443,
	"submission": 587, "submissions": 465, "imaps": 993, "pop3s": 995}

// overlap reports the first published port the action's port= list covers.
// An empty list means the action bans on all ports (iptables-allports).
func overlap(ports string, published []int) (int, bool) {
	if strings.TrimSpace(ports) == "" {
		if len(published) > 0 {
			return published[0], true
		}
		return 0, false
	}
	for _, part := range strings.Split(ports, ",") {
		lo, hi, ok := portRange(strings.TrimSpace(part))
		if !ok {
			continue
		}
		for _, p := range published {
			if p >= lo && p <= hi {
				return p, true
			}
		}
	}
	return 0, false
}

func portRange(s string) (int, int, bool) {
	if n, ok := serviceNames[s]; ok {
		return n, n, true
	}
	a, b, isRange := strings.Cut(s, ":")
	lo, err := strconv.Atoi(a)
	if err != nil {
		return 0, 0, false
	}
	if !isRange {
		return lo, lo, true
	}
	hi, err := strconv.Atoi(b)
	return lo, hi, err == nil
}

var durPart = regexp.MustCompile(`(\d+(?:\.\d+)?)\s*([a-z]*)`)

var durUnits = map[string]time.Duration{"": time.Second, "s": time.Second, "sec": time.Second,
	"m": time.Minute, "min": time.Minute, "h": time.Hour, "d": 24 * time.Hour,
	"w": 7 * 24 * time.Hour, "mo": 30 * 24 * time.Hour, "y": 365 * 24 * time.Hour}

// parseDuration reads fail2ban time values: "600", "10m", "1h30m", "1w".
// "-1" (permanent) returns -1s.
func parseDuration(s string) (time.Duration, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "-1" {
		return -time.Second, true
	}
	parts := durPart.FindAllStringSubmatch(s, -1)
	if len(parts) == 0 {
		return 0, false
	}
	var d time.Duration
	for _, p := range parts {
		unit, ok := durUnits[p[2]]
		if !ok {
			return 0, false
		}
		n, _ := strconv.ParseFloat(p[1], 64)
		d += time.Duration(n * float64(unit))
	}
	return d, true
}
