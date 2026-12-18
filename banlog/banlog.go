// Package banlog reads fail2ban's own log into ban events. It is public:
// `ssec f2b export` writes its JSON and the dashboards read it back.
// Changing Export or Event is a breaking change: bump SchemaVersion.
package banlog

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const SchemaVersion = 1

type Event struct {
	Time   time.Time `json:"time"`
	Jail   string    `json:"jail"`
	Action string    `json:"action"` // ban, unban, restore
	IP     string    `json:"ip"`     // masked unless the export asked for full IPs
}

type Export struct {
	Schema int       `json:"schema"`
	Host   string    `json:"host"`
	From   time.Time `json:"from"`
	To     time.Time `json:"to"`
	Masked bool      `json:"masked"`
	Events []Event   `json:"events"`
}

func (e *Export) Write(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(e)
}

// 2026-12-18 07:49:03,839 fail2ban.actions [3258]: NOTICE  [sshd] Ban 192.0.2.10
var line = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d+ fail2ban\.actions\s+\[\d+\]:\s+\w+\s+\[([^\]]+)\] (Ban|Unban|Restore Ban) (\S+)`)

var actions = map[string]string{"Ban": "ban", "Unban": "unban", "Restore Ban": "restore"}

// Parse reads one log stream. fail2ban writes local time without a zone,
// so loc must be the zone of the host that wrote the log.
func Parse(r io.Reader, loc *time.Location) ([]Event, error) {
	var out []Event
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		m := line.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		t, err := time.ParseInLocation(time.DateTime, m[1], loc)
		if err != nil {
			continue
		}
		if _, err := netip.ParseAddr(m[4]); err != nil {
			continue // never pass log garbage on as an address
		}
		out = append(out, Event{Time: t, Jail: m[2], Action: actions[m[3]], IP: m[4]})
	}
	return out, sc.Err()
}

// ReadFiles parses path and its rotations (path.1, path.2.gz, …), keeps
// events at or after since, and returns them in time order.
func ReadFiles(path string, since time.Time, loc *time.Location) ([]Event, error) {
	files, err := filepath.Glob(path + "*")
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("%s: no log files", path)
	}
	var all []Event
	for _, f := range files {
		ev, err := readFile(f, loc)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		for _, e := range ev {
			if !e.Time.Before(since) {
				all = append(all, e)
			}
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].Time.Before(all[j].Time) })
	return all, nil
}

func readFile(name string, loc *time.Location) ([]Event, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(name, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		r = gz
	}
	return Parse(r, loc)
}

// Mask keeps the network an address belongs to and drops the host part:
// IPv4 /24, IPv6 /48. Enough to group attackers, not to single out a person.
func Mask(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	bits := 48
	if a.Is4() || a.Is4In6() {
		a, bits = a.Unmap(), 24
	}
	p, _ := a.Prefix(bits)
	return p.String()
}
