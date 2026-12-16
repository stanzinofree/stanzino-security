// Package finding is the output contract shared by every ssec module.
// The pro dashboard reads only this JSON, never module internals, so any
// change here is a breaking change: bump SchemaVersion.
package finding

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

const SchemaVersion = 1

type Severity string

const (
	SevHigh   Severity = "high"
	SevMedium Severity = "medium"
	SevLow    Severity = "low"
	SevInfo   Severity = "info"
	SevOK     Severity = "ok"
)

func (s Severity) valid() bool {
	switch s {
	case SevHigh, SevMedium, SevLow, SevInfo, SevOK:
		return true
	}
	return false
}

// Finding is one check result. ID is stable across releases (e.g. "dns.dmarc.missing")
// so history and compliance mappings can key on it.
type Finding struct {
	ID          string   `json:"id"`
	Severity    Severity `json:"severity"`
	Title       string   `json:"title"`
	Detail      string   `json:"detail,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	Evidence    []string `json:"evidence,omitempty"` // raw records, lines, values the judgment rests on
	Refs        []string `json:"refs,omitempty"`     // RFCs, CIS ids, docs URLs
}

// Report is what a module writes: one target, one run.
type Report struct {
	Schema    int       `json:"schema"`
	Module    string    `json:"module"` // mail, web, host, f2b
	Target    string    `json:"target"` // domain, URL or hostname
	ScannedAt time.Time `json:"scanned_at"`
	Findings  []Finding `json:"findings"`
}

func New(module, target string) *Report {
	return &Report{Schema: SchemaVersion, Module: module, Target: target, ScannedAt: time.Now().UTC(), Findings: []Finding{}}
}

func (r *Report) Add(f Finding) { r.Findings = append(r.Findings, f) }

func (r *Report) Validate() error {
	if r.Schema != SchemaVersion {
		return fmt.Errorf("schema %d, want %d", r.Schema, SchemaVersion)
	}
	if r.Module == "" || r.Target == "" {
		return errors.New("module and target are required")
	}
	for i, f := range r.Findings {
		if f.ID == "" || f.Title == "" {
			return fmt.Errorf("finding %d: id and title are required", i)
		}
		if !f.Severity.valid() {
			return fmt.Errorf("finding %s: unknown severity %q", f.ID, f.Severity)
		}
	}
	return nil
}

// Write validates then encodes, so an invalid report never reaches disk.
func (r *Report) Write(w io.Writer) error {
	if err := r.Validate(); err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}
