package f2b

import (
	"strings"
	"testing"
)

// The generated files were also checked with `fail2ban-client -t` on
// fail2ban 1.0.2 (Debian bookworm); these tests pin what that check accepted.
func TestWriteJails(t *testing.T) {
	render := func(o JailOptions) string {
		t.Helper()
		var b strings.Builder
		if err := WriteJails(&b, o); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	plain := render(JailOptions{Presets: []string{"defaults", "sshd", "nginx-http-auth"}, Firewall: "nftables"})
	for _, want := range []string{"[DEFAULT]", "bantime.increment  = true", "[sshd]", "backend  = systemd", "logpath  = /var/log/nginx/error.log"} {
		if !strings.Contains(plain, want) {
			t.Errorf("plain: missing %q", want)
		}
	}
	if strings.Contains(plain, "banaction") {
		t.Error("plain: no Docker, banaction must stay fail2ban's default")
	}

	docker := render(JailOptions{Presets: []string{"sshd", "nginx-http-auth", "recidive"}, Docker: true, Firewall: "nftables"})
	sshd := docker[strings.Index(docker, "[sshd]"):strings.Index(docker, "[nginx-http-auth]")]
	if strings.Contains(sshd, "forward") {
		t.Error("sshd runs on the host: must keep the INPUT hook")
	}
	for _, want := range []string{"banaction = nftables[type=multiport, chain_hook=forward]", "actname=ban-host]", "actname=ban-docker, chain_hook=forward]"} {
		if !strings.Contains(docker, want) {
			t.Errorf("docker: missing %q", want)
		}
	}
	ipt := render(JailOptions{Presets: []string{"nginx-botsearch"}, Docker: true, Firewall: "iptables"})
	if !strings.Contains(ipt, "chain    = DOCKER-USER") || strings.Contains(ipt, "[chain=") {
		t.Errorf("iptables: %s", ipt)
	}
	if custom := render(JailOptions{Presets: []string{"nginx-http-auth"}, Firewall: "nftables", LogPath: "/srv/npm/logs/error.log"}); !strings.Contains(custom, "logpath  = /srv/npm/logs/error.log") {
		t.Error("--log ignored")
	}
}

func TestWriteJailsErrors(t *testing.T) {
	for _, o := range []JailOptions{
		{Presets: []string{"nope"}, Firewall: "nftables"},
		{Presets: []string{"sshd"}, Firewall: "pf"},
		{Presets: []string{"sshd", "recidive"}, Firewall: "nftables", LogPath: "/x"},
	} {
		if err := WriteJails(&strings.Builder{}, o); err == nil {
			t.Errorf("%+v: want error", o)
		}
	}
}
