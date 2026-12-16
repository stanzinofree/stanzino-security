// Package report holds the result types the mail checks produce. They are
// converted to the shared finding contract in internal/mail/convert.go.
package report

// Severity is ordered: worse() in checks keeps the highest value.
type Severity int

const (
	SeverityInfo Severity = iota
	SeverityPass
	SeverityLow // hardening, no exposure today
	SeverityWarn
	SeverityFail
)

func (s Severity) String() string {
	switch s {
	case SeverityPass:
		return "PASS"
	case SeverityLow:
		return "LOW"
	case SeverityWarn:
		return "WARN"
	case SeverityFail:
		return "FAIL"
	}
	return "INFO"
}

// Finding is one observation of a check. ID is local to the check
// (kebab-case, e.g. "policy-none"); the full ID is mail.<check ID>.<ID>.
type Finding struct {
	ID          string
	Severity    Severity
	Title       string
	Detail      string
	Remediation string
	Evidence    []string
	Refs        []string // extra sources for this finding only
}

type Fact struct {
	Label  string
	Value  string
	Kind   string
	Status Severity
	Note   string
}

type AlignRow struct {
	Label   string
	Kind    string
	Value   string
	Aligned bool
	Status  Severity
}

type Alignment struct {
	From   string
	Strict bool
	Rows   []AlignRow
}

type FCrDNSViz struct {
	SenderIP   string
	PTR        []string
	AForward   []string
	LoopOK     bool
	ForwardErr string
	PTRErr     string
}

type RecordGroup struct {
	Title   string
	Records []string
}

// CheckResult is one check's outcome. ID (kebab-case, frozen once released)
// and Refs (the standards the check implements) are required.
type CheckResult struct {
	ID           string
	Refs         []string
	Name         string
	Status       Severity
	Summary      string
	Findings     []Finding
	Records      []string
	RecordGroups []RecordGroup
	Facts        []Fact
	Alignment    *Alignment
	FCrDNS       *FCrDNSViz
}
