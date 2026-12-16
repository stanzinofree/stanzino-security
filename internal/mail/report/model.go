package report

import (
	"encoding/json"
	"strings"
	"time"
)

type Severity int

const (
	SeverityInfo Severity = iota
	SeverityPass
	SeverityWarn
	SeverityFail
)

func (s Severity) String() string {
	switch s {
	case SeverityPass:
		return "PASS"
	case SeverityWarn:
		return "WARN"
	case SeverityFail:
		return "FAIL"
	default:
		return "INFO"
	}
}

func (s Severity) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

// UnmarshalJSON accepts the wire-format strings emitted by MarshalJSON
// (PASS/WARN/FAIL/INFO) so a persisted *Report round-trips cleanly through
// store.WriteReport → store.ReadReport. Without this method the enum is
// write-only: ReadReport surfaces `json: cannot unmarshal string ... of
// type report.Severity` the moment a stored Report contains any Check with
// a non-INFO status.
//
// Unknown strings fall back to SeverityInfo to keep the read path
// permissive — an unknown severity is never worse than INFO in the
// `worse()` ordering, so a future producer that introduces a new tier
// without coordinating an UnmarshalJSON bump cannot accidentally elevate
// the worst-severity of legacy reports.
func (s *Severity) UnmarshalJSON(data []byte) error {
	var v string
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	switch strings.ToUpper(v) {
	case "PASS":
		*s = SeverityPass
	case "WARN":
		*s = SeverityWarn
	case "FAIL":
		*s = SeverityFail
	default:
		*s = SeverityInfo
	}
	return nil
}

type Finding struct {
	Severity    Severity `json:"severity"`
	Title       string   `json:"title"`
	Detail      string   `json:"detail,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	Evidence    []string `json:"evidence,omitempty"`
	ScoreDelta  int      `json:"score_delta,omitempty"`
	ScoreAfter  int      `json:"score_after,omitempty"`
}

type Fact struct {
	Label  string   `json:"label"`
	Value  string   `json:"value"`
	Kind   string   `json:"kind"` // from,rp,spf,dkim,dmarc,txt,pct,rua,ruf,sp,adkim,aspf,strict,relaxed,ip,a,ptr,ehlo,tls,bimi,mode,selector,algo,mx,vmc,logo
	Status Severity `json:"status,omitempty"`
	Note   string   `json:"note,omitempty"`
}

type AlignRow struct {
	Label   string   `json:"label"`
	Kind    string   `json:"kind"`
	Value   string   `json:"value"`
	Aligned bool     `json:"aligned"`
	Status  Severity `json:"status"`
}

type Alignment struct {
	From   string     `json:"from"`
	Strict bool       `json:"strict"`
	Rows   []AlignRow `json:"rows,omitempty"`
}

type FCrDNSViz struct {
	SenderIP   string   `json:"sender_ip"`
	PTR        []string `json:"ptr,omitempty"`
	AForward   []string `json:"a_forward,omitempty"`
	LoopOK     bool     `json:"loop_ok"`
	ForwardErr string   `json:"forward_err,omitempty"`
	PTRErr     string   `json:"ptr_err,omitempty"`
}

type RecordGroup struct {
	Title   string   `json:"title"`
	Records []string `json:"records,omitempty"`
}

type CheckResult struct {
	Name         string        `json:"name"`
	Slug         string        `json:"slug"`
	Category     string        `json:"category,omitempty"`
	Tags         []string      `json:"tags,omitempty"`
	Status       Severity      `json:"status"`
	Score        int           `json:"score,omitempty"`
	Summary      string        `json:"summary,omitempty"`
	Findings     []Finding     `json:"findings,omitempty"`
	Records      []string      `json:"records,omitempty"`
	RecordGroups []RecordGroup `json:"record_groups,omitempty"`
	Facts        []Fact        `json:"facts,omitempty"`
	Alignment    *Alignment    `json:"alignment,omitempty"`
	FCrDNS       *FCrDNSViz    `json:"fcrdns,omitempty"`
}

// ScoreCheck restituisce un punteggio sintetico per una singola superficie.
// È intenzionalmente più semplice del punteggio globale: serve a confrontare
// hostname e siti, non a sostituire il dettaglio dei finding.
func ScoreCheck(c CheckResult) int {
	switch c.Status {
	case SeverityPass:
		return 100
	case SeverityWarn:
		return 75
	case SeverityFail:
		return 35
	default:
		return 60
	}
}

// Slugify produces a DOM-safe id from the check name.
func Slugify(s string) string {
	s = strings.ToLower(s)
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			out = append(out, c)
		case c == ' ', c == '-', c == '_', c == '/':
			out = append(out, '-')
		}
	}
	return string(out)
}

type Upstream struct {
	SPF   string `json:"spf,omitempty"`
	DKIM  string `json:"dkim,omitempty"`
	DMARC string `json:"dmarc,omitempty"`
}

type Counters struct {
	Pass int `json:"pass"`
	Warn int `json:"warn"`
	Fail int `json:"fail"`
	Info int `json:"info"`
}

type Report struct {
	GeneratedAt time.Time              `json:"generated_at"`
	Subject     string                 `json:"subject,omitempty"`
	From        string                 `json:"from,omitempty"`
	FromDomain  string                 `json:"from_domain,omitempty"`
	ReturnPath  string                 `json:"return_path,omitempty"`
	OriginIP    string                 `json:"origin_ip,omitempty"`
	MessageID   string                 `json:"message_id,omitempty"`
	Upstream    Upstream               `json:"upstream,omitempty"`
	Counters    Counters               `json:"counters"`
	Score       int                    `json:"score"`
	Checks      []CheckResult          `json:"checks"`
	Meta        map[string]interface{} `json:"meta,omitempty"`
}

func (r *Report) WorstSeverity() Severity {
	worst := SeverityInfo
	for _, c := range r.Checks {
		if c.Status > worst {
			worst = c.Status
		}
	}
	return worst
}

func (r *Report) Add(c CheckResult) {
	if c.Slug == "" {
		c.Slug = Slugify(c.Name)
	}
	r.Checks = append(r.Checks, c)
}

// Finalize computes counters and a 0-100 score.
func (r *Report) Finalize() {
	r.Counters = Counters{}
	for _, c := range r.Checks {
		switch c.Status {
		case SeverityPass:
			r.Counters.Pass++
		case SeverityWarn:
			r.Counters.Warn++
		case SeverityFail:
			r.Counters.Fail++
		default:
			r.Counters.Info++
		}
	}
	r.Score = scoreFromCounters(r.Counters)
	r.AnnotateFixImpact()
}

// AnnotateFixImpact stima l'effetto isolato di ogni remediation sul punteggio.
// Assume che il fix porti il check di un livello verso PASS; le stime non sono
// additive quando più finding appartengono allo stesso check.
func (r *Report) AnnotateFixImpact() {
	base := r.Score
	for i := range r.Checks {
		check := &r.Checks[i]
		if check.Status < SeverityWarn {
			continue
		}
		target := check.Status - 1
		counters := r.Counters
		decrementSeverity(&counters, check.Status)
		incrementSeverity(&counters, target)
		after := scoreFromCounters(counters)
		for j := range check.Findings {
			finding := &check.Findings[j]
			finding.ScoreDelta = 0
			finding.ScoreAfter = 0
			if finding.Remediation == "" || finding.Severity < SeverityWarn {
				continue
			}
			finding.ScoreDelta = after - base
			finding.ScoreAfter = after
		}
	}
}

func scoreFromCounters(c Counters) int {
	weighted := c.Pass*10 + c.Warn*5
	total := (c.Pass + c.Warn + c.Fail) * 10
	if total == 0 {
		return 0
	}
	return (weighted * 100) / total
}

func decrementSeverity(c *Counters, severity Severity) {
	switch severity {
	case SeverityPass:
		c.Pass--
	case SeverityWarn:
		c.Warn--
	case SeverityFail:
		c.Fail--
	default:
		c.Info--
	}
}

func incrementSeverity(c *Counters, severity Severity) {
	switch severity {
	case SeverityPass:
		c.Pass++
	case SeverityWarn:
		c.Warn++
	case SeverityFail:
		c.Fail++
	default:
		c.Info++
	}
}
