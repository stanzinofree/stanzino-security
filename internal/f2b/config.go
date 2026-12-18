package f2b

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// Config is the effective fail2ban configuration as dumped by
// `fail2ban-client -d`: defaults, includes and interpolation already resolved
// by fail2ban itself, so we never re-implement its INI semantics.
type Config struct {
	Global map[string]string
	Jails  []*Jail
}

type Jail struct {
	Name     string
	Backend  string
	Settings map[string]string // bantime, findtime, maxretry, bantime.increment…
	IgnoreIP []string
	LogPaths []string
	Actions  []Action
	Started  bool
}

type Action struct {
	Name  string
	Hook  string // "input", "forward" or "" when the action adds no firewall rule
	Ports string // the action's port= value: "ssh", "http,https", "0:65535"
}

func (c *Config) jail(name string) *Jail {
	for _, j := range c.Jails {
		if j.Name == name {
			return j
		}
	}
	return nil
}

// ParseDump reads `fail2ban-client -d` output. Lines that are not Python
// lists (fail2ban's own warnings) are skipped.
func ParseDump(r io.Reader) (*Config, error) {
	cfg := &Config{Global: map[string]string{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 16<<20) // action definitions are long single lines
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "[") {
			continue
		}
		cmd, err := parsePyList(line)
		if err != nil {
			return nil, fmt.Errorf("dump line %d: %w", n, err)
		}
		cfg.apply(cmd)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) apply(cmd []any) {
	verb, _ := at(cmd, 0).(string)
	name, _ := at(cmd, 1).(string)
	switch verb {
	case "add":
		backend, _ := at(cmd, 2).(string)
		c.Jails = append(c.Jails, &Jail{Name: name, Backend: backend, Settings: map[string]string{}})
	case "start":
		if j := c.jail(name); j != nil {
			j.Started = true
		}
	case "set":
		if j := c.jail(name); j != nil && len(cmd) >= 4 {
			j.set(str(cmd[2]), cmd[3:])
		} else if len(cmd) == 3 {
			c.Global[name] = str(cmd[2])
		}
	case "multi-set":
		if j := c.jail(name); j != nil && str(at(cmd, 2)) == "action" {
			j.setAction(str(at(cmd, 3)), at(cmd, 4))
		}
	}
}

func (j *Jail) set(key string, vals []any) {
	switch key {
	case "addignoreip":
		for _, v := range vals {
			j.IgnoreIP = append(j.IgnoreIP, str(v))
		}
	case "addlogpath":
		j.LogPaths = append(j.LogPaths, str(vals[0]))
	case "addaction":
		j.Actions = append(j.Actions, Action{Name: str(vals[0])})
	default:
		j.Settings[key] = str(vals[0])
	}
}

// iptablesChain finds the chain an iptables action inserts its jump into:
// "-I INPUT -p tcp -j f2b-sshd". The chain= option itself stays unresolved
// ("<known/chain>") in the dump, the rendered actionstart does not.
var iptablesChain = regexp.MustCompile(`-I\s+([A-Za-z][A-Za-z0-9_-]*)\s`)

func (j *Jail) setAction(name string, props any) {
	var a *Action
	for i := range j.Actions {
		if j.Actions[i].Name == name {
			a = &j.Actions[i]
		}
	}
	if a == nil {
		return
	}
	kv := map[string]string{}
	pairs, _ := props.([]any)
	for _, p := range pairs {
		if pair, ok := p.([]any); ok && len(pair) == 2 {
			kv[str(pair[0])] = str(pair[1])
		}
	}
	a.Ports = kv["port"]
	switch {
	case kv["chain_hook"] != "":
		a.Hook = strings.ToLower(kv["chain_hook"])
	default:
		if m := iptablesChain.FindStringSubmatch(kv["actionstart"]); m != nil {
			a.Hook = hookOf(m[1])
		}
	}
}

// hookOf maps an iptables chain to where it sees traffic. Docker-published
// ports are DNATed and only cross FORWARD (DOCKER-USER), never INPUT.
func hookOf(chain string) string {
	switch strings.ToUpper(chain) {
	case "INPUT":
		return "input"
	case "FORWARD", "DOCKER-USER":
		return "forward"
	}
	return strings.ToLower(chain)
}

func at(l []any, i int) any {
	if i < len(l) {
		return l[i]
	}
	return nil
}

func str(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}
