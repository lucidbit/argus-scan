package report

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lucidbit/argus-scan/internal/safe"
	"github.com/lucidbit/argus-scan/internal/scan"
	"github.com/lucidbit/argus-scan/internal/triage"
)

func Partial(r *scan.Result) bool { return coverage(r).Partial || r.Hunt != nil && r.Hunt.RulesPartial }

func (p *printer) coverage(r *scan.Result) {
	var notes []string
	s := &r.Stats
	if s.First != nil && s.Last != nil {
		p.row("Window", s.First.Format(time.RFC3339Nano)+" to "+s.Last.Format(time.RFC3339Nano))
	}
	if len(s.Days) > 0 {
		for i := 0; i < len(s.Days); {
			d := s.Days[i]
			end := i + 1
			for end < len(s.Days) && s.Days[end].Grade == d.Grade && s.Days[end].Gap == d.Gap {
				end++
			}
			span := d.Date
			if end > i+1 {
				span += " to " + s.Days[end-1].Date
			}
			message := span + "  " + d.Grade
			if d.Gap {
				message += " (over one hour without observations)"
			}
			p.row("UTC days", message)
			i = end
		}
	}
	for _, issue := range s.ScopeIssues[:min(5, len(s.ScopeIssues))] {
		label := scope(issue.Host, issue.Point)
		if issue.Source > 0 {
			label += fmt.Sprintf("  source %d", issue.Source)
		}
		p.row("Scope", issue.Date+"  "+issue.Grade+label)
	}
	if n := len(s.ScopeIssues) - 5; n > 0 {
		p.row("Scope", plural(n, "additional coverage issue")+" listed in JSON.")
	}
	if s.Allowed > 0 {
		p.row("Allowed", plural(s.Allowed, "allowlisted observation")+" excluded from detection.")
	}
	if len(r.Watch) > 0 {
		var never, allowlisted []string
		for _, w := range r.Watch {
			switch {
			case !w.Seen:
				never = append(never, safe.Text(w.Indicator))
			case w.Allowlisted > 0:
				allowlisted = append(allowlisted, safe.Text(w.Indicator))
			}
		}
		line := fmt.Sprintf("%d of %d followed addresses and networks seen.", len(r.Watch)-len(never), len(r.Watch))
		if len(never) > 0 {
			line += " Never seen: " + some(never, 10) + "."
		}
		if len(allowlisted) > 0 {
			line += " With allowlisted requests, kept out of analysis: " + some(allowlisted, 10) + "."
		}
		p.row("Followed", line)
	}
	if t := r.Timeline; t != nil && t.Omitted > 0 {
		p.row("Timeline", plural(t.Omitted, "request")+" beyond max_timeline_rows left out of timeline.csv.")
	}
	if t := r.Timeline; t != nil && t.GroupsLeftOut > 0 {
		p.row("Timeline", plural(t.GroupsLeftOut, "rotation group")+" left out of timeline.csv: standard input cannot be read a second time. Pass the log as a file.")
	}
	if s.Excluded > 0 || s.Late > 0 {
		p.row("Selection", fmt.Sprintf("%d excluded by time or host. %d over five minutes late in their file, included in time order.", s.Excluded, s.Late))
	}
	if s.Limited {
		notes = append(notes, "daily calendar limited")
	}
	if s.MissingCore > 0 {
		notes = append(notes, plural(s.MissingCore, "observation")+" missing core request fields")
	}
	if s.Unresolved > 0 {
		notes = append(notes, plural(s.Unresolved, "unresolved forwarded chain"))
	}
	if s.Derived > 0 {
		p.row("Proxies", plural(s.Derived, "client address")+" derived from trusted forwarding chains.")
	}
	if n := r.Correlation.Unindexed; n > 0 {
		notes = append(notes, plural(n, "observation")+" outside the join index")
	}
	if n := r.Correlation.Ambiguous; n > 0 {
		notes = append(notes, plural(n, "ambiguous ID")+" kept separate")
	}
	if r.Correlation.Joined > 0 {
		p.row("Joined", plural(r.Correlation.Joined, "edge and origin pair")+" counted once.")
	}
	if n := r.Stats.Skipped; n > 0 {
		notes = append(notes, plural(n, "skipped line"))
	}
	if n := len(r.Stats.Errors); n > 0 {
		notes = append(notes, plural(n, "file error"))
	}
	if n := r.Segments; n > 0 {
		notes = append(notes, plural(n, "extra analysis segment")+" for busy addresses. Framework checks may miss activity across segments")
	}
	if n := r.Omitted; n > 0 {
		notes = append(notes, plural(n, "omitted framework record"))
	}
	if n := r.Review.Omitted; n > 0 {
		notes = append(notes, plural(n, "lower-ranked visit")+" omitted")
	}
	if n := r.Review.RotationOmitted; n > 0 {
		notes = append(notes, plural(n, "lower-ranked rotation group")+" omitted")
	}
	if len(r.Review.Limits) > 0 {
		notes = append(notes, "limited checks include "+strings.Join(r.Review.Limits, ", "))
	}
	if r.Hunt != nil && r.Hunt.RulesPartial {
		notes = append(notes, "See the request review for gaps in optional checks")
	}
	if len(notes) == 0 && r.Hunt != nil && r.Hunt.ReadPartial && s.MissingAgent > 0 {
		notes = append(notes, "Some source records lack a User-Agent")
	}
	if len(notes) == 0 && r.Hunt != nil && s.Requests == 0 {
		notes = append(notes, "No eligible requests")
	}
	if len(notes) == 0 && Partial(r) {
		notes = append(notes, "check the dates and available fields")
	}
	if len(notes) > 0 {
		p.row("Coverage", "Partial. "+strings.Join(notes, ". ")+".")
	}
	if r.Review.Omitted > 0 || r.Review.RotationOmitted > 0 {
		p.row("Export", "Use --events -o events.jsonl to save every detected visit and rotation group.")
	}
	if r.Stats.Requests == 0 {
		return
	}
	p.row("Checks", fmt.Sprintf("Request patterns and activity assessed. Origin status recorded for %d of %d observations.", s.OriginKnown, s.Observations))
	if r.Stats.MissingAgent > 0 {
		missing := plural(s.MissingAgent, "request")
		if r.Hunt != nil && s.Requests != s.Observations {
			missing = fmt.Sprintf("%d of %s", s.MissingAgent, plural(s.Observations, "source record"))
		}
		p.row("Clients", missing+" without a client label. Client-family and header comparisons are limited.")
	}
	if r.Stats.MissingStatus+r.Stats.MissingSize > 0 {
		p.row("Outcomes", fmt.Sprintf("Missing status on %s observations and size on %s. Response and volume checks require these fields.", safe.Count(r.Stats.MissingStatus), safe.Count(r.Stats.MissingSize)))
	}
	if !r.SeparateFiles && r.Stats.MissingHost > 0 && r.Stats.LogFiles() > 1 {
		p.row("Scope", plural(r.Stats.MissingHost, "request")+" without a host. Use --separate-files for unrelated logs.")
	}
	if r.Review.CatchAll > 0 {
		p.row("Defaults", plural(r.Review.CatchAll, "likely catch-all response")+" excluded from volume checks.")
	}
}

func scope(app, point string) string {
	if point != "" && app != "" {
		return "  " + app + " (" + point + ")"
	}
	if app+point != "" {
		return "  " + app + point
	}
	return ""
}

func observation(e triage.Record) string {
	status := e.Outcome
	if e.Status != nil {
		status = fmt.Sprintf("%d", *e.Status)
		if e.Outcome == "catch-all" {
			status += " (likely catch-all)"
		}
	}
	if e.EdgeAction != "" {
		status += ", edge " + e.EdgeAction
	}
	if e.Edge != nil {
		status += ", " + e.Edge.Point + " " + e.Edge.Action
		if e.Edge.Status != nil {
			status += fmt.Sprintf(" %d", *e.Edge.Status)
		}
		status += " at " + e.Edge.Where
		if e.Edge.SuppliedAgent {
			status += ", User-Agent from edge"
		}
		if e.Edge.SuppliedReferer {
			status += ", Referer from edge"
		}
		if (e.Status == nil || *e.Status < 200) && e.Edge.OriginStatus >= 200 {
			status += ", origin status from edge"
		}
	}
	if origin := e.LinkedOrigin; origin != nil {
		status += ", no final origin status at " + origin.Where
		if origin.SuppliedAgent {
			status += ", User-Agent from origin"
		}
		if origin.SuppliedReferer {
			status += ", Referer from origin"
		}
	}
	if e.RequestID != "" {
		status += ", ID " + e.RequestID
	}
	if e.IP != e.Peer && e.Peer != "" {
		status += ", peer " + e.Peer
	}
	if e.OriginStatus > 0 {
		status += fmt.Sprintf(", origin %d", e.OriginStatus)
	}
	if e.Size != nil {
		status += ", " + size(*e.Size)
	}
	if e.UserAgent != "" {
		status += ", User-Agent marker " + strconv.Quote(e.UserAgent)
	}
	return fmt.Sprintf("%s  %s  %s %s  [%s]  %s", e.Time.Format(time.RFC3339Nano), e.IP, e.Method, e.URI, status, e.Where)
}

func (p *printer) triage(r *scan.Result, details bool) {
	p.coverage(r)
	if r.Hunt != nil {
		defer p.hunt(r, details)
	}
	for _, match := range r.Correlation.Examples {
		if !match.Joined || details {
			p.row("Join", match.Reason)
			for _, e := range match.Observations {
				p.add("    " + observation(e))
			}
		}
	}
	if r.Stats.Requests == 0 {
		return
	}
	review := r.Review
	top := r.Top
	if top == 0 {
		top = 10
	}
	if review.Total == 0 && len(review.Rotations) == 0 {
		if r.Hunt != nil {
			return
		}
		p.row("Review", "No rule matched the parsed requests. Check coverage before closing the investigation.")
		return
	}
	if len(review.Rotations) > 0 {
		p.heading("Possible IP rotation")
		shown := min(top, len(review.Rotations))
		for _, g := range review.Rotations[:shown] {
			p.add(fmt.Sprintf("  %s  %s%s", g.Rule, plural(len(g.Addresses), "address"), scope(g.Application, g.Point)))
			p.ratings(g.Severity, g.Priority)
			if g.SeverityReason != g.Reason && !strings.HasPrefix(g.Reason, g.SeverityReason) {
				p.paragraph(g.SeverityReason, "")
			}
			p.paragraph(g.Reason, "")
			if details {
				var outcomes []string
				for name, count := range g.Responses {
					outcomes = append(outcomes, fmt.Sprintf("%s %d", name, count))
				}
				slices.Sort(outcomes)
				p.paragraph(fmt.Sprintf("Recorded outcomes  %s. %d blocked at the edge. %d with origin responses.", strings.Join(outcomes, ", "), g.Blocked, g.OriginResponses), "")
				for _, e := range g.Evidence {
					p.add("    " + observation(e))
				}
			} else {
				p.paragraph(some(g.Addresses, 8)+"  ("+g.Evidence[0].Where+")", "")
			}
		}
		if shown < review.RotationTotal {
			p.paragraph(fmt.Sprintf("Showing %d of %d groups. JSON contains %d.", shown, review.RotationTotal, len(review.Rotations)), "")
		}
		p.paragraph("Shared activity is a lead. Check for proxies and authorized testing before associating the addresses.", dim)
	}
	if review.Total == 0 {
		return
	}
	shown := min(top, len(review.Incidents))
	p.heading(fmt.Sprintf("Investigate first   %d of %s", shown, plural(review.Total, "visit")))
	for i, item := range review.Incidents[:shown] {
		first := item.Checks[0]
		label := first.ID
		if first.ID == triage.ARTEXUA {
			label += " " + first.Evidence.UserAgent
		}
		p.add(fmt.Sprintf("  %2d  %-16s %s%s", i+1, item.IP, label, scope(item.Application, item.Point)))
		if attack := attackLabel(item.Attribution); attack != "" {
			p.add(wrap(attack+" ("+item.AgentConfidence+" confidence in agent activity)", "      ", "      ", width, true)...)
			if details {
				p.paragraph(item.AttributionReason, "")
			}
		}
		for _, x := range item.Exploits {
			p.add(wrap(exploitLabel(x), "      ", "      ", width, true)...)
			if len(x.Commands) > 0 {
				p.add(wrap("Commands: "+quoteAll(x.Commands), "      ", "        ", width, true)...)
			}
			for _, in := range x.Inputs {
				if strings.Contains(in, ": ") {
					p.add(wrap("Reads "+in, "      ", "        ", width, true)...)
				}
			}
		}
		for _, rel := range item.Related {
			for _, x := range rel.Exploits {
				p.add(wrap("Same client at "+rel.Point+": "+exploitLabel(x), "      ", "        ", width, true)...)
			}
		}
		p.ratings(item.Severity, item.Priority)
		if details {
			if item.SeverityReason != item.PriorityReason {
				p.paragraph(item.SeverityReason, "")
			}
			p.paragraph(item.PriorityReason, "")
			if item.PhaseEvidence != nil {
				p.add("      " + observation(*item.PhaseEvidence))
			}
			for _, check := range item.Checks {
				label := check.ID + "  " + check.Priority
				if check.Reason != item.SeverityReason && check.Reason != item.PriorityReason {
					label += "  " + check.Reason
				}
				p.paragraph(label, "")
				if check.Before != nil {
					p.add("      " + observation(*check.Before))
				}
				p.add("      " + observation(check.Evidence))
			}
			p.paragraph("Next  "+item.Next, dim)
		} else {
			p.add(fmt.Sprintf("      %s  %s  %s", first.Evidence.Time.Format("2006-01-02 15:04:05Z"), first.Evidence.Outcome, first.Evidence.Where))
			if last := item.Checks[len(item.Checks)-1]; last.ID == triage.ARTEXUA && first.ID != last.ID {
				p.add(fmt.Sprintf("      %s  %s  %s", last.ID, last.Evidence.UserAgent, last.Evidence.Where))
			}
		}
	}
	if !details {
		p.paragraph("Use --details for the original line references, related checks and next steps.", dim)
	}
	p.add("")
}

func (p *printer) ratings(severity, priority string) {
	p.add(fmt.Sprintf("      Threat severity %-8s    Investigation priority %s", strings.ToUpper(severity), strings.ToUpper(priority)))
}

// Share deliberately uses an allowlist of numeric aggregates. It never
// receives a renderer for individual records or file-level metadata.
func Share(w io.Writer, r *scan.Result, machine bool) error {
	review := r.Review
	s, p := review.Severities, review.Priorities
	if machine {
		obj := map[string]any{
			"type": "summary", "tool": "argus", "version": Version,
			"partial": Partial(r), "requests": r.Stats.Requests, "skipped": r.Stats.Skipped,
			"file_errors": len(r.Stats.Errors), "visits": r.Visits,
			"priority_visits": review.Total, "priorities": p, "severities": s, "rotation_groups": review.RotationTotal,
			"omitted": review.Omitted, "rotation_omitted": review.RotationOmitted,
		}
		if r.Hunt != nil {
			obj["request_counts"] = r.Hunt.Counts
			obj["rules_partial"] = r.Hunt.RulesPartial
			if r.Hunt.Demo {
				obj["synthetic"] = true
			}
		}
		return json.NewEncoder(w).Encode(obj)
	}
	title := "Aggregate review"
	if r.Hunt != nil && r.Hunt.Demo {
		title += " · Synthetic demo"
	}
	_, err := fmt.Fprintf(w, "Argus %s   %s\n"+
		"%s in %s   %s   %s   Partial coverage: %t\n"+
		"%s to review   %s\n"+
		"Outside retention limits   %s   %s\n"+
		"Threat severity          Critical %d   High %d   Medium %d   Low %d\n"+
		"Investigation priority                High %d   Medium %d   Low %d\n",
		Version, title, plural(r.Stats.Requests, "request"), plural(r.Visits, "visit"), plural(r.Stats.Skipped, "skipped line"), plural(len(r.Stats.Errors), "file error"), Partial(r),
		plural(review.Total, "visit"), plural(review.RotationTotal, "possible IP rotation group"),
		plural(review.Omitted, "visit"), plural(review.RotationOmitted, "rotation group"),
		s["critical"], s["high"], s["medium"], s["low"], p["high"], p["medium"], p["low"])
	if err == nil && r.Hunt != nil {
		return HuntSummary(w, r)
	}
	return err
}

func lineSummary(r *scan.Result) map[string]any {
	obj := map[string]any{
		"experimental_ai": r.ExperimentalAI, "read": coverage(r), "priority_visits": r.Review.Total,
		"priorities": r.Review.Priorities, "severities": r.Review.Severities, "omitted": r.Review.Omitted,
		"limited_checks": r.Review.Limits, "catch_all_responses": r.Review.CatchAll,
		"rotation_groups": r.Review.RotationTotal, "rotation_omitted": r.Review.RotationOmitted,
	}
	if r.Hunt != nil {
		h := r.Hunt.Result
		h.Endpoints = nil
		obj["hunt"] = h
		obj["partial"] = h.Partial
	}
	return obj
}

func JSONLines(w io.Writer, r *scan.Result) error {
	enc := json.NewEncoder(w)
	write := func(kind string, value any) error {
		return enc.Encode(struct {
			Type    string `json:"type"`
			Version string `json:"version"`
			Data    any    `json:"data"`
		}{kind, Version, value})
	}
	if err := write("summary", lineSummary(r)); err != nil {
		return err
	}
	for _, g := range r.Review.Rotations {
		if err := write("rotation", g); err != nil {
			return err
		}
	}
	for _, v := range r.Review.Incidents {
		if err := write("incident", v); err != nil {
			return err
		}
	}
	for _, v := range r.Flagged {
		if err := write("framework", source(v)); err != nil {
			return err
		}
	}
	for _, v := range r.Hinted {
		if err := write("hint", source(v)); err != nil {
			return err
		}
	}
	return nil
}
