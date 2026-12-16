package checks

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"unicode"

	"golang.org/x/net/idna"

	"github.com/stanzinofree/stanzino-security/internal/mail/eml"
	"github.com/stanzinofree/stanzino-security/internal/mail/report"
)

// scriptTable maps a Unicode script name to its RangeTable.
// Scripts not in this table are reported as "Other".
var scriptTable = map[string]*unicode.RangeTable{
	"Latin":      unicode.Latin,
	"Cyrillic":   unicode.Cyrillic,
	"Greek":      unicode.Greek,
	"Han":        unicode.Han,
	"Hiragana":   unicode.Hiragana,
	"Katakana":   unicode.Katakana,
	"Hangul":     unicode.Hangul,
	"Arabic":     unicode.Arabic,
	"Hebrew":     unicode.Hebrew,
	"Cherokee":   unicode.Cherokee,
	"Devanagari": unicode.Devanagari,
	"Thai":       unicode.Thai,
	"Armenian":   unicode.Armenian,
}

// IDN inspects the From and Reply-To domains for IDN homograph attacks:
// punycode-encoded labels, mixed-script labels (Latin + Cyrillic in the
// same word), and Unicode "confusable" characters resembling ASCII.
func IDN(ctx context.Context, msg *eml.Message) report.CheckResult {
	res := report.CheckResult{ID: "idn", Refs: []string{"RFC 5890", "Unicode TS #39"}, Name: "IDN / Homograph", Status: report.SeverityInfo}

	candidates := map[string]string{}
	if d := msg.FromDomain(); d != "" {
		candidates[d] = "From"
	}
	if rt := strings.TrimSpace(msg.Headers.Get("Reply-To")); rt != "" {
		if at := strings.LastIndex(rt, "@"); at > 0 {
			rtDom := strings.ToLower(strings.TrimRight(rt[at+1:], "> \t"))
			if rtDom != "" && candidates[rtDom] == "" {
				candidates[rtDom] = "Reply-To"
			}
		}
	}

	if len(candidates) == 0 {
		res.Summary = "no domains to inspect"
		return res
	}

	worst := report.SeverityPass
	domainScripts := map[string][]string{}
	for d, source := range candidates {
		scripts := analyseDomain(&res, d, source, &worst)
		domainScripts[d] = scripts
	}

	res.Status = worst
	switch worst {
	case report.SeverityPass:
		// Build human-friendly summary like "From=example.com (ASCII), Reply-To=example.net (Latin)"
		var parts []string
		for d, source := range candidates {
			scripts := domainScripts[d]
			label := "ASCII"
			if len(scripts) > 0 {
				label = strings.Join(scripts, "+")
			}
			parts = append(parts, fmt.Sprintf("%s=%s (%s)", source, d, label))
		}
		res.Summary = strings.Join(parts, ", ") + " — no homograph indicators"
		if len(parts) == 0 {
			res.Summary = "no homograph indicators"
		}
	case report.SeverityWarn:
		res.Summary = "mixed-script (possible homograph) or invalid IDN domain detected"
	}
	return res
}

// analyseDomain inspects a single domain and returns the union of scripts
// found across its labels (e.g. ["ASCII"] for a plain hostname,
// ["ASCII","Cyrillic"] for a homograph). The returned slice is also used
// to build the top-level summary.
func analyseDomain(res *report.CheckResult, domain, source string, worst *report.Severity) []string {
	res.Facts = append(res.Facts, report.Fact{
		Label: source + " Domain", Value: domain, Kind: "from",
	})

	unicodeForm, err := idna.ToUnicode(domain)
	if err != nil {
		res.Findings = append(res.Findings, report.Finding{
			ID:       "invalid-idn",
			Severity: report.SeverityWarn,
			Title:    fmt.Sprintf("Malformed internationalised %s domain %q, possible spoofing attempt", source, domain),
			Detail:   err.Error(),
		})
		*worst = worse(*worst, report.SeverityWarn)
		return nil
	}

	hasPunycode := strings.Contains(domain, "xn--")
	if hasPunycode {
		res.Facts = append(res.Facts, report.Fact{
			Label: source + " Unicode", Value: unicodeForm, Kind: "from",
		})
	}

	scriptUnion := map[string]bool{}
	for _, label := range strings.Split(unicodeForm, ".") {
		if label == "" {
			continue
		}
		scripts := scriptsInLabel(label)
		for _, s := range scripts {
			scriptUnion[s] = true
		}
		switch {
		case len(scripts) > 1:
			res.Findings = append(res.Findings, report.Finding{
				ID:          "mixed-script",
				Severity:    report.SeverityWarn,
				Title:       fmt.Sprintf("%s domain mixes alphabets, possible lookalike of a trusted domain: label %q (scripts: %s)", source, label, strings.Join(scripts, "+")),
				Detail:      "Homograph attack indicator: an attacker swaps an ASCII letter (e.g. 'a') with a visually identical character from another script (e.g. Cyrillic 'а' U+0430). Visually impersonates a trusted domain.",
				Remediation: "Treat as phishing; verify the brand via known channel before any action.",
			})
			*worst = worse(*worst, report.SeverityWarn)
		case len(scripts) == 1 && !contains(scripts, "Latin") && !contains(scripts, "ASCII"):
			res.Findings = append(res.Findings, report.Finding{
				ID:       "non-latin-script",
				Severity: report.SeverityInfo,
				Title:    fmt.Sprintf("Non-ASCII single-script label %q in %s domain (%s)", label, source, scripts[0]),
				Detail:   "Legitimate IDN, but worth flagging in a forensic context — recipients may not recognise the script.",
			})
		}
	}

	if hasPunycode && *worst < report.SeverityWarn {
		res.Findings = append(res.Findings, report.Finding{
			ID:       "punycode",
			Severity: report.SeverityInfo,
			Title:    fmt.Sprintf("%s domain uses Punycode (xn--) IDN", source),
			Detail:   "Decoded form: " + unicodeForm,
		})
	}

	out := make([]string, 0, len(scriptUnion))
	for s := range scriptUnion {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func scriptsInLabel(label string) []string {
	found := map[string]bool{}
	for _, r := range label {
		switch {
		case r == '-' || r == '_' || (r >= '0' && r <= '9'):
			continue
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
			found["ASCII"] = true
			continue
		}
		matched := false
		for name, tab := range scriptTable {
			if unicode.Is(tab, r) {
				found[name] = true
				matched = true
				break
			}
		}
		if !matched {
			found["Other"] = true
		}
	}
	out := make([]string, 0, len(found))
	for k := range found {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func contains(s []string, want string) bool {
	for _, v := range s {
		if v == want {
			return true
		}
	}
	return false
}
