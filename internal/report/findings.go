package report

import (
	_ "embed"
	"encoding/csv"
	"fmt"
	"html/template"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lucidbit/argus-scan/internal/detect"
	"github.com/lucidbit/argus-scan/internal/hunt"
	"github.com/lucidbit/argus-scan/internal/scan"
	"github.com/lucidbit/argus-scan/internal/triage"
)

const schema = "argus.report/v1-beta.1"

type rating struct {
	Level  string `json:"level"`
	Reason string `json:"reason"`
}

// A report is a projection of the decisions, including rotation hypotheses.
// A supporting observation can illustrate more than one rule. Its source
// number and line are the same in every view.
type findingRow struct {
	ID          string `json:"id"`
	Application string `json:"application"`
	Point       string `json:"observation_point"`
	Severity    rating `json:"severity"`
	Priority    rating `json:"priority"`
	detect.Attribution
	Observed struct {
		Clients  []string  `json:"clients"`
		Requests int       `json:"requests"`
		Start    time.Time `json:"start"`
		End      time.Time `json:"end"`
	} `json:"observed"`
	Outcome struct {
		Blocked   *int           `json:"edge_blocked"`
		Origin    *int           `json:"origin_responses"`
		Responses map[string]int `json:"rotation_outcomes,omitempty"`
		Access    string         `json:"data_access"`
	} `json:"outcome"`
	Evidence []citation       `json:"evidence"`
	Exploits []triage.Exploit `json:"exploits,omitempty"`
	Related  []triage.Related `json:"related,omitempty"`
	Next     string           `json:"next_step"`
}
type citation struct {
	Signal      string        `json:"signal"`
	Description string        `json:"description"`
	Record      triage.Record `json:"record"`
}

func findings(r *scan.Result) []findingRow {
	rows := make([]findingRow, 0, len(r.Review.Incidents)+len(r.Review.Rotations))
	for i := range r.Review.Incidents {
		v := &r.Review.Incidents[i]
		row := findingRow{ID: fmt.Sprintf("F-%04d", i+1), Application: v.Application, Point: v.Point, Attribution: v.Attribution, Exploits: v.Exploits, Related: v.Related, Next: v.Next}
		row.Severity = rating{v.Severity, v.SeverityReason}
		row.Priority = rating{v.Priority, v.PriorityReason}
		row.Observed.Clients = []string{v.IP}
		row.Observed.Requests, row.Observed.Start, row.Observed.End = v.Requests, v.First, v.Last
		row.Outcome.Blocked, row.Outcome.Origin, row.Outcome.Access = &v.Blocked, &v.OriginResponses, "not-established"
		if v.PhaseEvidence != nil {
			row.Evidence = append(row.Evidence, citation{"priority", v.PriorityReason, *v.PhaseEvidence})
		}
		for _, c := range v.Checks {
			if c.Before != nil {
				row.Evidence = append(row.Evidence, citation{c.ID, "Preceding observation", *c.Before})
			}
			row.Evidence = append(row.Evidence, citation{c.ID, c.Reason, c.Evidence})
		}
		rows = append(rows, row)
	}
	for i := range r.Review.Rotations {
		g := &r.Review.Rotations[i]
		row := findingRow{ID: fmt.Sprintf("R-%04d", i+1), Application: g.Application, Point: g.Point, Attribution: detect.Attribution{Association: detect.Unattributed}, Next: "Check for shared proxies and authorized activity before linking clients."}
		row.Severity = rating{g.Severity, g.SeverityReason}
		row.Priority = rating{g.Priority, g.Reason}
		row.Observed.Clients = g.Addresses
		row.Observed.Requests, row.Observed.Start, row.Observed.End = g.Requests, g.First, g.Last
		row.Outcome.Blocked, row.Outcome.Origin, row.Outcome.Access = &g.Blocked, &g.OriginResponses, "not-established"
		row.Outcome.Responses = g.Responses
		for _, e := range g.Evidence {
			row.Evidence = append(row.Evidence, citation{g.Rule, "Possible shared activity", e})
		}
		rows = append(rows, row)
	}
	return rows
}

//go:embed report.html
var page string

//go:embed hunt.html
var leads string

var htmlReport = template.Must(template.New("report").Funcs(template.FuncMap{
	"kind": outcome, "facts": facts, "sourceTitle": sourceTitle, "missing": missing, "guidance": guidance, "emptyReview": emptyReview,
	"checksFor": checksFor, "reviewSource": reviewSource,
	"offset":      func(n int) int { return n - 1 },
	"clock":       func(t time.Time) string { return t.UTC().Format("02 Jan 2006 · 15:04:05") },
	"attackLabel": attackLabel,
	"exploit":     exploitLabel,
	"quoteAll":    quoteAll,
	"observed":    observation,
	"plural":      plural,
	"clients":     func(values []string) string { return strings.Join(values, ", ") },
	"utc":         func(t time.Time) string { return t.Format(time.RFC3339Nano) },
}).Parse(page + strings.TrimSpace(leads)))

func HTML(w io.Writer, r *scan.Result, share bool) error {
	data := struct {
		Hunt                              *hunt.Review
		Counts                            *hunt.Counts
		Links                             map[string][]string
		Demo                              bool
		Version                           string
		Partial, Share                    bool
		Requests, Visits, Groups, Skipped int
		OmittedVisits, OmittedGroups      int
		Severities, Priorities            map[string]int
		Read                              *readSummary
		Limits                            []string
		Rows                              []findingRow
	}{Version: Version, Share: share, Partial: Partial(r), Requests: r.Stats.Requests, Visits: r.Review.Total, Groups: r.Review.RotationTotal, Skipped: r.Stats.Skipped}
	data.Severities, data.Priorities = r.Review.Severities, r.Review.Priorities
	data.OmittedVisits, data.OmittedGroups = r.Review.Omitted, r.Review.RotationOmitted
	if r.Hunt != nil {
		data.Counts = &r.Hunt.Counts
		data.Demo = r.Hunt.Demo
	}
	if !share {
		c := coverage(r)
		data.Read = &c
		data.Rows = findings(r)
		if r.Hunt != nil {
			data.Hunt = r.Hunt
			data.Links = map[string][]string{}
			for _, row := range data.Rows {
				for _, e := range row.Evidence {
					k := fmt.Sprintf("%d:%d", e.Record.FileNumber, e.Record.Line)
					if !slices.Contains(data.Links[k], row.ID) {
						data.Links[k] = append(data.Links[k], row.ID)
					}
				}
			}
		}
		data.Limits = r.Review.Limits
	}
	return htmlReport.Execute(w, data)
}

// Avoid spreadsheet formula interpretation after leading whitespace. A
// lone "-", which logs write for a missing header, is no formula.
func cell(value string) string {
	v := strings.TrimSpace(value)
	if v != "" && v != "-" && strings.ContainsRune("=+-@", rune(v[0])) {
		return "'" + value
	}
	return value
}

func CSV(w io.Writer, r *scan.Result, table string) error {
	out := csv.NewWriter(w)
	write := func(values ...string) {
		for i, v := range values {
			values[i] = cell(v)
		}
		_ = out.Write(values) // checked via Error after the final Flush
	}
	switch table {
	case "rules", "leads":
		if err := huntCSV(r.Hunt, table, write, out.Error); err != nil {
			return err
		}
		out.Flush()
		return out.Error()
	case "summary":
		s, p := r.Review.Severities, r.Review.Priorities
		keys := []string{"requests", "visits_to_review", "possible_rotation_groups", "skipped", "partial",
			"severity_critical", "severity_high", "severity_medium", "severity_low", "priority_high", "priority_medium", "priority_low", "omitted_visits", "omitted_rotation_groups"}
		values := []string{strconv.Itoa(r.Stats.Requests), strconv.Itoa(r.Review.Total), strconv.Itoa(r.Review.RotationTotal), strconv.Itoa(r.Stats.Skipped), strconv.FormatBool(Partial(r)),
			strconv.Itoa(s["critical"]), strconv.Itoa(s["high"]), strconv.Itoa(s["medium"]), strconv.Itoa(s["low"]),
			strconv.Itoa(p["high"]), strconv.Itoa(p["medium"]), strconv.Itoa(p["low"]),
			strconv.Itoa(r.Review.Omitted), strconv.Itoa(r.Review.RotationOmitted)}
		if h := r.Hunt; h != nil {
			c := h.Counts
			if h.Demo {
				keys = append(keys, "synthetic")
				values = append(values, "true")
			}
			keys = append(keys, "matching_requests", "hits", "lead_requests", "lead_hits", "native_only", "optional_only", "overlap", "rules_partial")
			values = append(values, strconv.Itoa(c.Matching), strconv.Itoa(c.Hits), strconv.Itoa(c.Leads), strconv.Itoa(c.LeadHits), strconv.Itoa(c.NativeOnly), strconv.Itoa(c.OptionalOnly), strconv.Itoa(c.Overlap), strconv.FormatBool(h.RulesPartial))
		}
		write(keys...)
		write(values...)
		out.Flush()
		return out.Error()
	case "findings":
		write("id", "priority", "reason", "application", "clients", "start", "end", "requests", "next_step", "severity", "severity_reason",
			"association", "framework", "agent_confidence", "attribution_reason", "exploits")
	case "evidence":
		write("id", "rule", "reason", "source", "line", "offset", "time", "precision", "peer", "client", "observation_point", "method", "target", "outcome", "status", "edge_action", "edge_status", "origin_status", "request_id", "joined_edge", "joined_origin", "user_agent_from", "referer_from", "user_agent")
	case "endpoints":
		write("id", "application", "method", "target", "observation_point", "outcome", "source_line")
	case "lookups":
		write("id", "start", "end", "client", "source_line", "id_kind", "request_id", "edge_source_line", "origin_source_line")
	case "timeline":
		// Targets and headers are attacker-supplied: every cell is escaped.
		write(slices.Clone(scan.TimelineHeader)...)
		if err := r.Timeline.Write(func(values []string) error {
			write(values...)
			return out.Error()
		}, r.Review.Incidents); err != nil {
			return err
		}
		out.Flush()
		return out.Error()
	default:
		return fmt.Errorf("unknown table %q", table)
	}
	status := func(n *int) string {
		if n == nil || *n <= 0 {
			return ""
		}
		return strconv.Itoa(*n)
	}
	for _, v := range findings(r) {
		start, end := v.Observed.Start.Format(time.RFC3339Nano), v.Observed.End.Format(time.RFC3339Nano)
		if table == "findings" {
			var named []string
			for _, x := range v.Exploits {
				named = append(named, exploitLabel(x))
			}
			write(v.ID, v.Priority.Level, v.Priority.Reason, v.Application, strings.Join(v.Observed.Clients, ", "), start, end, strconv.Itoa(v.Observed.Requests), v.Next, v.Severity.Level, v.Severity.Reason,
				v.Association, v.Framework, v.AgentConfidence, v.AttributionReason, strings.Join(named, "; "))
			continue
		}
		seen := map[[2]int]bool{}
		for _, ev := range v.Evidence {
			e := ev.Record
			k := [2]int{e.FileNumber, e.Line}
			if table != "evidence" && seen[k] {
				continue
			}
			seen[k] = true
			edge, action, es := "", e.EdgeAction, e.EdgeStatus
			var origin, agent, referer string
			if e.Edge != nil {
				edge, action, es = e.Edge.Where, e.Edge.Action, e.Edge.Status
				if e.Edge.SuppliedAgent {
					agent = edge
				}
				if e.Edge.SuppliedReferer {
					referer = edge
				}
			} else if e.LinkedOrigin != nil {
				origin = e.LinkedOrigin.Where
				if e.LinkedOrigin.SuppliedAgent {
					agent = origin
				}
				if e.LinkedOrigin.SuppliedReferer {
					referer = origin
				}
			}
			switch table {
			case "evidence":
				write(v.ID, ev.Signal, ev.Description, strconv.Itoa(e.FileNumber), strconv.Itoa(e.Line), strconv.FormatInt(e.Offset, 10), e.Time.Format(time.RFC3339Nano), e.Precision, e.Peer, e.IP, e.Point, e.Method, e.URI, e.Outcome, status(e.Status), action, status(es), status(&e.OriginStatus), e.RequestID, edge, origin, agent, referer, e.UserAgent)
			case "endpoints":
				write(v.ID, v.Application, e.Method, e.URI, e.Point, e.Outcome, e.Where)
			case "lookups":
				write(v.ID, start, end, e.IP, e.Where, e.IDKind, e.RequestID, edge, origin)
			}
		}
	}
	out.Flush()
	return out.Error()
}
