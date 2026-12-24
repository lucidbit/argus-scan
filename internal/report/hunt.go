package report

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lucidbit/argus-scan/internal/hunt"
	"github.com/lucidbit/argus-scan/internal/logs"
	"github.com/lucidbit/argus-scan/internal/safe"
	"github.com/lucidbit/argus-scan/internal/scan"
)

func HuntSummary(w io.Writer, r *scan.Result) error {
	c := r.Hunt.Counts
	summary := plural(c.Matching, "matching request")
	if len(r.Hunt.Coverage) > 0 {
		summary = fmt.Sprintf("%s · %s · %d optional only · %d also matched core · %d core only", plural(c.Leads, "lead request"), plural(c.LeadHits, "optional hit"), c.OptionalOnly, c.Overlap, c.NativeOnly)
	}
	if !r.Hunt.CountsOnly && Partial(r) {
		summary += " · Partial coverage"
	}
	_, err := fmt.Fprintln(w, summary)
	return err
}

func missing(c hunt.Coverage) string {
	var parts []string
	for f, n := range c.Missing {
		parts = append(parts, fmt.Sprintf("%s × %d", f, n))
	}
	slices.Sort(parts)
	return strings.Join(parts, ", ")
}

func guidance(c hunt.Coverage) string {
	if c.Limited > 0 {
		if c.Missing["parameter"] > 0 {
			return "Check the original queries for unusually many distinct keys."
		}
		return "Narrow the selection to check for catch-all responses."
	}
	for _, f := range []string{"origin.status", "origin.bytes"} {
		if c.Missing[f] > 0 {
			return "Add origin records with a matching request ID, status and response size."
		}
	}
	if c.Missing["query"] > 0 || c.Missing["target"] > 0 {
		return "Include a complete request target or an explicit query column."
	}
	if c.Missing["parameter"] > 0 {
		return "Check for repeated parameters or malformed query encoding."
	}
	if c.Missing["host"] > 0 {
		return "Include the logged application host."
	}
	return "Add the missing fields to the log selection."
}

func outcome(kind string) string {
	switch kind {
	case "origin_recorded":
		return "Origin recorded"
	case "upstream_reported":
		return "Upstream reported by edge"
	case "edge_only":
		return "Edge only"
	case "catch_all":
		return "Possible catch-all"
	case "blocked":
		return "Blocked by edge"
	case "conflict":
		return "Conflicting records"
	default:
		return "Outcome unknown"
	}
}

func facts(o hunt.Observation) string {
	point := o.Point
	if point == "" {
		point = "Log"
	}
	if o.Status != nil {
		point += fmt.Sprintf(" %d", *o.Status)
	}
	if o.Bytes != nil {
		s := size(*o.Bytes)
		if *o.Bytes >= 1024 {
			s = strings.TrimSuffix(s, "B") + "iB"
		}
		point += " · " + s
	}
	if o.Action != "" {
		point += " · " + o.Action
	}
	if o.Upstream > 0 {
		point += fmt.Sprintf(" · upstream %d", o.Upstream)
	}
	if o.AgentFromHere {
		point += " · supplied User-Agent"
	}
	if o.RefererFromHere {
		point += " · supplied Referer"
	}
	return point
}

func sourceLabel(src hunt.Source) string {
	switch src.Trust {
	case "embedded":
		return "Embedded pilot"
	case "verified":
		return "Verified pack"
	default:
		return "Unsigned draft"
	}
}

func sourceTitle(s hunt.Source) string {
	label := sourceLabel(s) + " · " + s.Namespace
	if s.Version > 0 {
		label += fmt.Sprintf(" v%d", s.Version)
	}
	return label + " · " + plural(len(s.Rules), "rule")
}

// Explain an empty selection without mistaking excluded or authorized
// traffic for an unsupported log format.
func emptyReview(h *hunt.Review) string {
	c := h.Counts
	switch {
	case c.Allowed > 0:
		return "All selected requests were allowlisted. Check the scope of --allow."
	case c.Excluded > 0:
		hosts := len(h.Selection.Apps) > 0
		dates := h.Selection.Since != nil || h.Selection.Until != nil
		if hosts && dates {
			return "No requests passed both filters. Check --app and the UTC time window."
		}
		if hosts {
			return "No requests matched --app. Check the logged host names."
		}
		return "No requests fell in the selected UTC time window. Check --since and --until."
	case c.Skipped > 0:
		return "No supported requests were parsed. Check the log format and skipped lines."
	default:
		return "No request records were read. Check for empty or unreadable files."
	}
}

// Keep the first few checks readable even when many team rules match a
// request. A separate disclosure in HTML retains all the remaining advice.
type advice struct {
	Rule   *hunt.Rule
	Fields []string
}

type requestChecks struct {
	Core  []string
	Rules []advice
}

func checksFor(h *hunt.Review, hits []hunt.Hit) requestChecks {
	var checks requestChecks
	for _, hit := range hits {
		if rule := h.Lookup(hit.ID); rule != nil {
			checks.Rules = append(checks.Rules, advice{rule, hit.Fields})
		} else {
			checks.Core = append(checks.Core, hit.ID)
		}
	}
	return checks
}

func reviewSource(h *hunt.Review, path string) string {
	if h.Demo {
		return "demo"
	}
	if path == "-" {
		return "stdin"
	}
	return safe.Text(path)
}

func (p *printer) hunt(r *scan.Result, details bool) {
	h := r.Hunt
	c := h.Counts
	p.heading("Request review · " + h.Profile + " profile")
	if h.Demo {
		p.row("Demo", "Synthetic input. Try these checks on your logs with --profile hunt.")
	}
	if c.Requests == 0 {
		p.paragraph(emptyReview(h), "")
	}
	if len(h.Coverage) == 0 {
		p.row("Core", fmt.Sprintf("%d matching requests · %d hits", c.Matching, c.Hits))
		return
	}
	for _, src := range h.Content {
		p.row("Rules", sourceTitle(src))
		if details {
			p.row("SHA-256", src.SHA256)
		}
	}
	if c.Leads == 0 && c.Requests > 0 {
		if h.Partial {
			p.paragraph("No optional matches in the available data. Check the gaps below.", "")
		} else {
			p.paragraph("No optional matches in "+plural(c.Requests, "request")+" checked.", "")
		}
	} else if c.Leads > 0 {
		p.row("Leads", fmt.Sprintf("%s on %s · %s", plural(c.Leads, "request"), plural(h.EndpointCount, "endpoint"), plural(c.LeadHits, "optional hit")))
		p.row("Overlap", fmt.Sprintf("%d optional only · %d also matched core · %d core only", c.OptionalOnly, c.Overlap, c.NativeOnly))
		p.row("Findings", fmt.Sprintf("%d visits flagged · %d rotation groups", c.Visits, c.Groups))
	}
	top := max(1, r.Top)
	available := min(len(h.Endpoints), top)
	n := min(available, 1)
	if details {
		n = available
	}
	for _, g := range h.Endpoints[:n] {
		p.row("Endpoint", fmt.Sprintf("%s  %s %s · %s · %s", g.Name(), g.Method, g.Path, plural(g.Requests, "request"), plural(g.Clients, "client")))
		if g.Examples[0].Truncated {
			p.row("Path", "Shortened for display · example "+g.Examples[0].ID)
		}
		for _, e := range g.Examples {
			p.row(e.Timestamp.UTC().Format("15:04:05"), outcome(e.Review)+" · "+e.Client+" · "+e.Timestamp.UTC().Format("2006-01-02 UTC"))
			for _, o := range e.Observations {
				name := reviewSource(h, r.Stats.Files[o.Source-1].Path)
				p.row("Source", fmt.Sprintf("%s · %s line %d", facts(o), name, o.Line))
			}
			matched := checksFor(h, e.Hits).Rules
			for _, hit := range matched[:min(len(matched), top)] {
				rule := hit.Rule
				p.row("Matched", rule.Title+" ("+rule.ID+")")
				p.row("Next", rule.Next)
				if details {
					p.row("Ordinary use", rule.Expected)
					p.row("Limits", rule.Limit)
				}
			}
			if len(matched) > top {
				p.row("More", fmt.Sprintf("%s matched this request. Use --top %d to show all.", plural(len(matched)-top, "more rule"), len(matched)))
			}
			if !details {
				break
			}
		}
	}
	if h.EndpointCount > n {
		hint := "Use -o DIR for all endpoints in leads.csv."
		if !details && available > n {
			hint = "Use --details to see all of them."
			if h.EndpointCount > available {
				hint = fmt.Sprintf("Use --details for the first %d or -o DIR for all endpoints in leads.csv.", available)
			}
		}
		p.paragraph(fmt.Sprintf("Showing %d of %d endpoints. %s", n, h.EndpointCount, hint), "")
	} else if !details && n == 1 && len(h.Endpoints[0].Examples) > 1 {
		p.paragraph("Use --details to see the other examples for this endpoint.", "")
	}
	if c.Leads > 0 && !h.Stream {
		p.paragraph("Use --matches on a scan to save every matching request.", "")
	}
	// Keep coverage failures visible even if many rules have mixed results.
	var gaps, mixed, complete []hunt.Coverage
	for _, cov := range h.Coverage {
		switch {
		case cov.Unavailable() || cov.Limited > 0:
			gaps = append(gaps, cov)
		case cov.Unknown > 0:
			mixed = append(mixed, cov)
		case details:
			complete = append(complete, cov)
		}
	}
	rows := slices.Concat(gaps, mixed, complete)
	shown := min(len(rows), top)
	for _, cov := range rows[:shown] {
		p.row("Rule", cov.ID+" · "+coverageText(cov))
	}
	if shown < len(rows) {
		p.paragraph(fmt.Sprintf("Showing %d of %d rule results. Increase --top or use --json for all rules.", shown, len(rows)), "")
	}
}

func coverageText(c hunt.Coverage) string {
	s := fmt.Sprintf("%d matched · %d ruled out · %d unknown", c.Matches, c.Miss, c.Unknown)
	if c.Unknown > 0 {
		s += " (" + missing(c) + "). " + guidance(c)
		if c.Limited > 0 {
			s += fmt.Sprintf(" %d reached evaluation limits.", c.Limited)
		}
	}
	return s
}

func RuleList(w io.Writer, h *hunt.Review) error {
	var b strings.Builder
	for _, s := range h.Content {
		fmt.Fprintln(&b, sourceTitle(s))
		for _, rule := range s.Rules {
			fmt.Fprintf(&b, "  %s r%d · %s\n    %s · %s\n", rule.ID, rule.Revision, rule.Title, strings.Join(rule.Fields, ", "), plural(rule.Examples, "example"))
		}
		if s.Trust == "embedded" && len(s.Rules) > 0 {
			fmt.Fprintf(&b, "\nTry an example with argus rules explain %s\n", s.Rules[0].ID)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// RuleCheck is also used for content-only checks. Omit scan counters there
// so zeroes never imply that a log was processed.
func RuleCheck(w io.Writer, h *hunt.Review, stats *logs.Stats, machine bool) error {
	scanned := stats != nil
	selection := h.Selection
	where := func(o hunt.Observation) string {
		name := safe.Text(stats.Files[o.Source-1].Path)
		if name == "-" {
			name = "stdin"
		}
		return fmt.Sprintf("%s line %d", name, o.Line)
	}
	if machine {
		obj := map[string]any{"ok": true, "content": h.Content, "logs_checked": scanned}
		if scanned {
			obj["selection"] = selection
			obj["inputs"] = stats.Files
			obj["read"] = h.ReadSummary(stats)
			obj["result"] = h.Result
		}
		if h.Diff != nil {
			if scanned {
				obj["comparison"] = h.Diff
			} else {
				changes := make([]hunt.RuleChange, len(h.Diff.Changes))
				for i, change := range h.Diff.Changes {
					changes[i] = change.RuleChange
				}
				obj["comparison"] = map[string]any{"before_content": h.Diff.Before, "changes": changes}
			}
		}
		return json.NewEncoder(w).Encode(obj)
	}
	var b strings.Builder
	printSource := func(s hunt.Source) {
		fmt.Fprintf(&b, "%s · SHA-256 %s\n", sourceTitle(s), s.SHA256)
		if s.Signer != "" {
			fmt.Fprintf(&b, "  Signer %s\n", s.Signer)
		}
	}
	if h.Diff != nil {
		for _, s := range h.Diff.Before {
			b.WriteString("Before · ")
			printSource(s)
		}
		b.WriteString("After · ")
	}
	for _, s := range h.Content {
		printSource(s)
	}
	for _, r := range h.Active.Rules {
		fmt.Fprintf(&b, "  %s r%d · %s · %d examples passed\n    %s\n", r.ID, r.Revision, r.Title, len(r.Examples), strings.Join(r.Fields(), ", "))
	}
	if scanned {
		c := h.Counts
		fmt.Fprintf(&b, "\n%s checked · %d matched optional rules · %d skipped · %d excluded · %d allowlisted\n", plural(c.Requests, "request"), c.Leads, c.Skipped, c.Excluded, c.Allowed)
		if c.Requests == 0 {
			fmt.Fprintln(&b, "  "+emptyReview(h))
		}
		if h.RulesPartial {
			fmt.Fprintln(&b, "  Partial coverage · review the unknown results below.")
		}
		if h.ReadPartial {
			b.WriteString("  Input or analysis incomplete")
			if h.MissingAgent > 0 {
				fmt.Fprintf(&b, " · %d of %s without a User-Agent", h.MissingAgent, plural(c.Selected, "source record"))
			}
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "  %d optional only · %d also matched core · %d core only\n", c.OptionalOnly, c.Overlap, c.NativeOnly)
		if h.Diff == nil {
			for _, ep := range h.Endpoints[:min(3, len(h.Endpoints))] {
				e := ep.Examples[0]
				fmt.Fprintf(&b, "  %s · %s %s · %s · %s\n", ep.Name(), ep.Method, ep.Path, outcome(e.Review), where(e.Observations[0]))
			}
		}
		if selection.Since != nil {
			fmt.Fprintln(&b, "From", selection.Since.UTC().Format(time.RFC3339))
		}
		if selection.Until != nil {
			fmt.Fprintln(&b, "Until", selection.Until.UTC().Format(time.RFC3339))
		}
		if len(selection.Apps) > 0 {
			fmt.Fprintln(&b, "Hosts", safe.Text(strings.Join(selection.Apps, ", ")))
		}
		for _, c := range h.Coverage {
			fmt.Fprintf(&b, "  %s · %s\n", c.ID, coverageText(c))
		}
	}
	if d := h.Diff; d != nil {
		if scanned {
			fmt.Fprintf(&b, "\n%d matched before · %d after · %d gained · %d lost\n", d.MatchedBefore, h.Counts.Leads, d.Gained, d.Lost)
		}
		if d.Before[0].Version > h.Content[0].Version {
			fmt.Fprintln(&b, "Warning · lower pack version")
		}
		for _, x := range d.Changes {
			fmt.Fprintf(&b, "%s · %s", x.ID, x.Kind)
			if x.Old > 0 {
				fmt.Fprintf(&b, " · from r%d", x.Old)
			}
			if x.New > 0 {
				fmt.Fprintf(&b, " · to r%d", x.New)
			}
			if len(x.NewFields) > 0 {
				fmt.Fprint(&b, " · new fields ", strings.Join(x.NewFields, ", "))
			}
			if x.Advice {
				fmt.Fprint(&b, " · advice changed")
			}
			fmt.Fprintln(&b)
			for _, ex := range x.ChangedExamples {
				fmt.Fprintf(&b, "  Previous example %d · %s → %s\n", ex.Number, ex.Before, ex.After)
			}
			if !scanned || x.Before == nil {
				continue
			}
			fmt.Fprintf(&b, "  Before · %s\n", coverageText(*x.Before))
			if x.After == nil {
				continue
			}
			var keys []string
			for k, n := range x.Transitions {
				if n > 0 {
					keys = append(keys, k)
				}
			}
			slices.Sort(keys)
			for _, k := range keys {
				fmt.Fprintf(&b, "  %d %s\n", x.Transitions[k], strings.ReplaceAll(k, "_to_", " → "))
			}
			for _, ex := range x.Examples {
				e := ex.Evidence
				fmt.Fprintf(&b, "    %s · %s %s · %s", e.Timestamp.UTC().Format(time.RFC3339), e.Method, e.Path, strings.ReplaceAll(ex.Transition, "_to_", " → "))
				for _, o := range e.Observations {
					fmt.Fprint(&b, " · ", where(o))
				}
				if len(ex.Missing) > 0 {
					fmt.Fprint(&b, " · missing ", strings.Join(ex.Missing, ", "))
				}
				fmt.Fprintln(&b)
			}
		}
		if d.Omitted > 0 {
			fmt.Fprintln(&b, "Additional changed examples omitted", d.Omitted)
		}
	}
	if scanned && (len(stats.Errors) > 0 || len(stats.Unread) > 0) {
		var p printer
		p.inputWarnings(stats)
		b.WriteString(p.String())
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func huntCSV(h *hunt.Review, table string, write func(...string), check func() error) error {
	num := strconv.Itoa
	if table == "leads" {
		write("application", "method", "path", "source", "requests", "clients", "first", "last", "origin_recorded", "upstream_reported", "edge_only", "blocked", "catch_all", "conflict", "unresolved", "example")
		return h.EachEndpoint(func(e *hunt.Endpoint) error {
			m := e.Outcomes
			src := ""
			if e.Source > 0 {
				src = num(e.Source)
			}
			write(e.Application, e.Method, e.Path, src, num(e.Requests), num(e.Clients), e.First.Format(time.RFC3339Nano), e.Last.Format(time.RFC3339Nano), num(m["origin_recorded"]), num(m["upstream_reported"]), num(m["edge_only"]), num(m["blocked"]), num(m["catch_all"]), num(m["conflict"]), num(m["unresolved"]), e.Examples[0].ID)
			return check()
		})
	}
	write("id", "revision", "title", "match", "miss", "unknown", "in_scope", "missing", "author", "source", "trust", "content_sha256", "rule_sha256", "expected_use", "limit", "next")
	for _, c := range h.Coverage {
		r := h.Lookup(c.ID)
		for _, s := range h.Content {
			if s.Ref == r.Content {
				write(c.ID, num(r.Revision), r.Title, num(c.Matches), num(c.Miss), num(c.Unknown), num(c.Relevant), missing(c), r.Author, r.Source, s.Trust, s.SHA256, r.Digest, r.Expected, r.Limit, r.Next)
			}
		}
	}
	return check()
}
