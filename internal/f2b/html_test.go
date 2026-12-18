package f2b

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"html"
	"math/rand"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stanzinofree/stanzino-security/banlog"
	"github.com/stanzinofree/stanzino-security/finding"
)

// demoBans is synthetic, deterministic traffic on documentation ranges only
// (RFC 5737, RFC 3849): six jails so one folds into "other", night-heavy hours.
func demoBans(now time.Time) []banlog.Event {
	r := rand.New(rand.NewSource(7))
	jails := []struct {
		name   string
		perDay int
	}{{"sshd", 40}, {"nginx-botsearch", 18}, {"recidive", 4}, {"nginx-http-auth", 9}, {"postfix", 5}, {"dovecot", 3}}
	nets := []string{"192.0.2.%d", "198.51.100.%d", "203.0.113.%d", "2001:db8:%x::1"}
	var out []banlog.Event
	for d := 0; d < 30; d++ {
		for _, j := range jails {
			n := r.Intn(j.perDay*2 + 1)
			if d > 20 && j.name == "nginx-botsearch" {
				n *= 3 // a campaign in the last days
			}
			for i := 0; i < n; i++ {
				h := (r.Intn(10) + 22) % 24 // 22:00-07:00
				if r.Intn(3) == 0 {
					h = r.Intn(24)
				}
				t := now.AddDate(0, 0, -d).Truncate(24 * time.Hour).Add(time.Duration(h)*time.Hour + time.Duration(r.Intn(3600))*time.Second)
				ip := fmt.Sprintf(nets[r.Intn(len(nets))], r.Intn(40)+1)
				out = append(out, banlog.Event{Time: t, Jail: j.name, Action: "ban", IP: ip})
			}
		}
	}
	return out
}

func TestWriteHTML(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	rpt := finding.New("f2b", "host.example.com")
	rpt.ScannedAt = now
	no := false
	for _, f := range Analyze(Snapshot{Config: loadDump(t), Running: []string{"sshd", "nginx-http-auth", "npm-docker", "recidive"}, DockerPorts: []int{443}, SSHD: &no, Bans: demoBans(now), BansKnown: true, Now: now}) {
		rpt.Add(f)
	}
	var b strings.Builder
	if err := WriteHTML(&b, &Result{Report: rpt, Bans: demoBans(now), Now: now}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	sum := sha256.Sum256([]byte(reportCSS))
	if !strings.Contains(html.UnescapeString(out), "style-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'") {
		t.Error("CSP hash does not match the inlined CSS")
	}
	if !strings.Contains(out, "<style>"+reportCSS+"</style>") {
		t.Error("CSS altered by the template: hash would not match")
	}
	for _, bad := range []string{"<script", "http://", "https://fonts", " style="} {
		if strings.Contains(out, bad) {
			t.Errorf("page contains %q", bad)
		}
	}
	for _, want := range []string{"f2b.docker.input-chain", "class=\"seg s1\"", "class=\"h7\"", "s-other", "Most banned networks", "192.0.2.0/24"} {
		if !strings.Contains(out, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(out, "192.0.2.1<") || strings.Contains(out, "192.0.2.12<") {
		t.Error("unmasked address in page")
	}
	if p := os.Getenv("SSEC_DEMO_HTML"); p != "" {
		if err := os.WriteFile(p, []byte(out), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNiceCeil(t *testing.T) {
	for in, want := range map[int]int{1: 2, 3: 4, 5: 10, 11: 20, 45: 50, 51: 100, 130: 200} {
		if got := niceCeil(in); got != want {
			t.Errorf("niceCeil(%d) = %d, want %d", in, got, want)
		}
	}
}
