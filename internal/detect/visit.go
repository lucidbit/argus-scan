// Package detect evaluates an ordered visit without I/O. Only evidence
// selected for reporting survives the visit.
package detect

import (
	"slices"
	"time"

	"github.com/lucidbit/argus-scan/internal/logs"
	"github.com/lucidbit/argus-scan/internal/safe"
)

type Request = logs.Request

// Example is a sanitized observation. Missing numbers stay null in JSON.
type Example struct {
	Where  string    `json:"where"`
	Time   time.Time `json:"time"`
	Method string    `json:"method"`
	Path   string    `json:"path"`
	URI    string    `json:"uri"`
	Status *int      `json:"status"`
	Size   *int64    `json:"size"`
	Agent  string    `json:"user_agent"`
}

// Use the original client string for grouping, but never copy an ARTEX
// engagement identifier or unrelated header metadata into examples.
func (r *event) reportAgent() string {
	if r.artex != nil {
		return r.artex.Token
	}
	return safe.Redact(r.Client())
}

func example(r *event) Example {
	e := Example{Where: r.Where(), Time: r.Time, Method: r.Method, Path: safe.Redact(r.Path), URI: safe.Redact(r.URI()), Agent: r.reportAgent()}
	if r.Agent == "" {
		e.Agent = ""
	}
	if r.Status >= 0 {
		n := r.Status
		e.Status = &n
	}
	if r.Size >= 0 {
		n := r.Size
		e.Size = &n
	}
	return e
}

type Evidence struct {
	Name     string    `json:"-"`
	Level    string    `json:"level"`
	What     string    `json:"what"`
	Plain    string    `json:"-"`
	Examples []Example `json:"examples"`
}

const (
	Agent    = "ai-agent-attack"
	Possible = "possible-ai-agent"
	Label    = "artex-label"
)

type Visit struct {
	coarseTime, named        bool
	IP                       string
	Scope                    string
	Application, Point       string
	Segment                  bool
	Private                  bool
	AddressOrder             int // first occurrence of this address in the original input
	First, Last              time.Time
	Requests, AttackRequests int
	Clients                  map[string]int
	ClientOrder              []string
	AutomatedShare           float64
	Timing                   Timing
	Variation                Variation
	Kinds                    map[string]int
	Posing, Reasons          []string
	Examples                 []Example
	Verdict, Confidence      string
	Framework, Level         string
	Evidence, Hints          []Evidence
	Linked                   []string
	Exposure                 *Exposure
}

// Attribution travels with the incident, independently of the optional
// assessment history. Only catalog names and a bounded explanation are
// retained here. Raw headers and request targets stay out of the label.
type Attribution struct {
	Association       string `json:"association"`
	Framework         string `json:"framework,omitempty"`
	AgentConfidence   string `json:"agent_confidence,omitempty"`
	AttributionReason string `json:"attribution_reason,omitempty"`
}

const (
	Unattributed   = "unattributed"
	SuspectedARTEX = "suspected-artex-attack"
	SuspectedAgent = "suspected-ai-agent-attack"
)

type Variation struct {
	Endpoint string
	Requests int
}

// counts keeps first-seen order for ties. Never rely on map iteration for
// the order of reasons, examples or report rows.
type counts struct {
	keys   []string
	values map[string]int
}

func (c *counts) add(s string) {
	if c.values == nil {
		c.values = make(map[string]int)
	}
	if c.values[s] == 0 {
		c.keys = append(c.keys, s)
	}
	c.values[s]++
}

func (c counts) ranked() []string {
	keys := slices.Clone(c.keys)
	slices.SortStableFunc(keys, func(a, b string) int { return c.values[b] - c.values[a] })
	return keys
}

func uniqueSorted(items []string) []string { slices.Sort(items); return slices.Compact(items) }
