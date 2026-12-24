// Package report renders the decisions already made by the scan.
package report

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"time"

	"github.com/lucidbit/argus-scan/internal/detect"
	"github.com/lucidbit/argus-scan/internal/logs"
	"github.com/lucidbit/argus-scan/internal/scan"
	"github.com/lucidbit/argus-scan/internal/triage"
)

const Version = "0.10.0"

// An empty collection is an array or object. A missing decision, measurement
// or exposure assessment is null. Keep these distinct for downstream tools.
type readSummary struct {
	AllowedExamples []triage.Record  `json:"allowed_examples"`
	Selection       logs.Selection   `json:"selection"`
	Separate        bool             `json:"separate_files"`
	Correlation     scan.Correlation `json:"correlation"`
	Segments        int              `json:"extra_analysis_segments"`
	Omitted         int              `json:"omitted_framework_evidence"`
	Partial         bool             `json:"partial"`
	Watch           []scan.WatchStat `json:"watch,omitempty"`
	Timeline        *timelineSummary `json:"timeline,omitempty"`
	logs.Stats
	Addresses int `json:"addresses"`
	Visits    int `json:"visits"`
}

type variation struct {
	Endpoint *string `json:"endpoint"`
	Requests int     `json:"requests"`
}

type timing struct {
	Bursts     int      `json:"bursts"`
	ThinkShare float64  `json:"think_share"`
	Median     *float64 `json:"median_pause_s"`
	Spread     float64  `json:"spread"`
	Multi      float64  `json:"multi_request_steps"`
	Loop       bool     `json:"loop"`
}

type finding struct {
	Application    string            `json:"application"`
	Point          string            `json:"observation_point"`
	Segment        bool              `json:"partial_visit"`
	IP             string            `json:"ip"`
	Address        string            `json:"address"`
	Linked         []string          `json:"linked_addresses"`
	Verdict        *string           `json:"verdict"`
	Confidence     *string           `json:"confidence"`
	Framework      *string           `json:"framework"`
	Level          *string           `json:"framework_level"`
	Evidence       []detect.Evidence `json:"framework_evidence"`
	Requests       int               `json:"requests"`
	First          time.Time         `json:"first"`
	Last           time.Time         `json:"last"`
	Clients        map[string]int    `json:"clients"`
	ClientCount    int               `json:"client_count"`
	AutomatedShare float64           `json:"automated_share"`
	AttackRequests int               `json:"attack_requests"`
	Kinds          map[string]int    `json:"attack_kinds"`
	Variation      variation         `json:"attack_variations"`
	Timing         timing            `json:"timing"`
	Posing         []string          `json:"posing_browsers"`
	Reasons        []string          `json:"reasons"`
	Exposure       *detect.Exposure  `json:"exposed"`
	Examples       []detect.Example  `json:"attack_examples"`
	Hints          []detect.Evidence `json:"hints"`
}

func list[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func rounded(n float64) float64 { return math.RoundToEven(n*1000) / 1000 }

func source(v *detect.Visit) finding {
	t := v.Timing
	var median *float64
	if t.Bursts > 1 {
		m := math.RoundToEven(t.Median*10) / 10
		median = &m
	}
	address := "internet"
	if v.Private {
		address = "private"
	}
	clients := map[string]int{}
	for _, name := range v.ClientOrder[:min(len(v.ClientOrder), 20)] {
		clients[name] = v.Clients[name]
	}
	kinds := v.Kinds
	if kinds == nil {
		kinds = map[string]int{}
	}
	return finding{Application: v.Application, Point: v.Point, Segment: v.Segment,
		IP: v.IP, Address: address, Linked: list(v.Linked),
		Verdict: optional(v.Verdict), Confidence: optional(v.Confidence),
		Framework: optional(v.Framework), Level: optional(v.Level), Evidence: list(v.Evidence),
		Requests: v.Requests, First: v.First, Last: v.Last,
		Clients: clients, ClientCount: len(v.Clients), AutomatedShare: rounded(v.AutomatedShare),
		AttackRequests: v.AttackRequests, Kinds: kinds,
		Variation: variation{Endpoint: optional(v.Variation.Endpoint), Requests: v.Variation.Requests},
		Timing: timing{
			Bursts: t.Bursts, ThinkShare: rounded(t.ThinkShare), Median: median,
			Spread: rounded(t.Spread), Multi: rounded(t.Multi), Loop: t.Loop,
		},
		Posing: list(v.Posing), Reasons: list(v.Reasons), Exposure: v.Exposure,
		Examples: list(v.Examples), Hints: list(v.Hints),
	}
}

// Output is one file of a report directory, as provenance lists it.
type Output struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

// JSON writes the full report.
func JSON(w io.Writer, r *scan.Result) error { return writeJSON(w, r, nil) }

// BundleJSON writes the full report of a report directory, listing the
// files written before it in provenance.outputs.
func BundleJSON(w io.Writer, r *scan.Result, outputs []Output) error {
	if outputs == nil {
		outputs = []Output{}
	}
	return writeJSON(w, r, outputs)
}

// Encode each retained assessment as a separate value. The JSON encoder
// buffers its input object, so encoding one whole large report at once
// would keep both the report and a second serialized copy in memory.
func writeJSON(w io.Writer, r *scan.Result, outputs []Output) error {
	out := bufio.NewWriter(w)
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	writeRows := func(rows []*detect.Visit) error {
		for i, v := range rows {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := enc.Encode(source(v)); err != nil {
				return err
			}
		}
		return nil
	}
	fmt.Fprintf(out, "{\"tool\":\"argus\",\"version\":%q,\"experimental_ai\":%t,\"read\":", Version, r.ExperimentalAI)
	if err := enc.Encode(coverage(r)); err != nil {
		return err
	}
	fmt.Fprintf(out, ",\"schema\":%q,\"provenance\":", schema)
	provenance := map[string]any{
		"argus": Version, "rules": "embedded-" + Version, "signed": false,
		"enrichment": map[string]string{}, "inputs": r.Stats.Files,
		"selection": r.Selection, "separate_files": r.SeparateFiles,
	}
	if r.Hunt != nil {
		provenance["content"] = r.Hunt.Content
	}
	if outputs != nil {
		provenance["outputs"] = outputs
	}
	if err := enc.Encode(provenance); err != nil {
		return err
	}
	if r.Hunt != nil {
		fmt.Fprintf(out, ",\"partial\":%t,\"hunt\":", Partial(r))
		if err := enc.Encode(r.Hunt.Result); err != nil {
			return err
		}
	}
	out.WriteString(",\"coverage\":")
	if err := enc.Encode(r.Stats.Days); err != nil {
		return err
	}
	out.WriteString(",\"findings\":[")
	for i, row := range findings(r) {
		if i != 0 {
			out.WriteByte(',')
		}
		if err := enc.Encode(row); err != nil {
			return err
		}
	}
	out.WriteByte(']')
	out.WriteString(",\"triage\":")
	if err := enc.Encode(r.Review); err != nil {
		return err
	}
	out.WriteString(",\"flagged\":[")
	if err := writeRows(r.Flagged); err != nil {
		return err
	}
	fmt.Fprintf(out, "],\"not_flagged\":{\"addresses\":%d,\"visits\":%d,\"requests\":%d,\"with_attack_requests\":%d,\"hinted\":[", r.OtherAddresses, r.OtherVisits, r.OtherRequests, r.WithAttacks)
	if err := writeRows(r.Hinted); err != nil {
		return err
	}
	out.WriteString("]}}\n")
	return out.Flush()
}

type timelineSummary struct {
	Requests int `json:"requests"`
	Omitted  int `json:"omitted"`
	// GroupsLeftOut counts rotation groups without rows, read from
	// standard input, which cannot be read a second time.
	GroupsLeftOut int `json:"groups_left_out,omitempty"`
}

func coverage(r *scan.Result) readSummary {
	var timeline *timelineSummary
	if r.Timeline != nil {
		timeline = &timelineSummary{r.Timeline.Rows(), r.Timeline.Omitted, r.Timeline.GroupsLeftOut}
	}
	return readSummary{AllowedExamples: r.Allowed, Selection: r.Selection, Separate: r.SeparateFiles, Correlation: r.Correlation, Stats: r.Stats, Addresses: r.Addresses, Visits: r.Visits, Segments: r.Segments, Omitted: r.Omitted,
		Watch: r.Watch, Timeline: timeline,
		Partial: r.Correlation.Ambiguous > 0 || r.Correlation.Unindexed > 0 || r.Stats.Incomplete() || r.Segments > 0 ||
			len(r.Review.Limits) > 0 || r.Review.Omitted > 0 || r.Review.RotationOmitted > 0}
}
