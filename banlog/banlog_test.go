package banlog

import (
	"os"
	"testing"
	"time"
)

// testdata/fail2ban.log is real fail2ban 1.0.2 output: three sshd bans
// (192.0.2.10, 192.0.2.77, 172.17.0.1) and one unban.
func TestParse(t *testing.T) {
	f, err := os.Open("testdata/fail2ban.log")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ev, err := Parse(f, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	n := map[string]int{}
	for _, e := range ev {
		n[e.Action]++
		if e.Jail != "sshd" {
			t.Errorf("jail %q", e.Jail)
		}
	}
	if n["ban"] != 3 || n["unban"] != 1 || len(ev) != 4 {
		t.Errorf("events = %v", n)
	}
	if ev[0].IP != "192.0.2.10" || ev[0].Time.Format(time.DateTime) != "2026-12-18 07:49:03" {
		t.Errorf("first = %+v", ev[0])
	}
}

func TestMask(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.77":       "192.0.2.0/24",
		"2001:db8:1:2::5":  "2001:db8:1::/48",
		"::ffff:192.0.2.9": "192.0.2.0/24",
		"not-an-ip":        "not-an-ip",
	} {
		if got := Mask(in); got != want {
			t.Errorf("Mask(%q) = %q, want %q", in, got, want)
		}
	}
}
