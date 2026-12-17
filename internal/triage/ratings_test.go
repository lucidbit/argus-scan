package triage

import (
	"strconv"
	"strings"
	"testing"
)

func TestVisitRatingsAndPrecedence(t *testing.T) {
	// Only the origin's own response or an explicit upstream field can
	// promote a request match to high investigation priority.
	for _, tc := range []struct {
		name, point, action                       string
		status, upstream                          int
		severity, level, severityWhy, priorityWhy string
	}{
		{"unspecified server", "", "", 200, 0, high, medium, "response body", "No qualifying origin"},
		{"edge allow", "edge", "allow", 200, 0, high, medium, "response body", "No qualifying origin"},
		{"origin denial", "origin", "", 403, 0, low, medium, "403", "No qualifying origin"},
		{"unknown response", "", "", -1, 0, medium, medium, "unknown", "No qualifying origin"},
		{"origin reply", "origin", "", 200, 0, high, high, "200", "origin response"},
		{"redirect", "origin", "", 302, 0, low, high, "302", "origin response"},
		{"upstream reply", "edge", "allow", 503, 200, medium, high, "503", "origin response"},
		{"blocked", "edge", "block", 403, 0, low, low, "403", "blocked at the edge"},
		{"conflicting block", "edge", "block", 403, 200, low, medium, "403", "conflicts"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := exercise(1, func(_ int, req *row, obs *signal) {
				req.Point, req.EdgeAction = tc.point, tc.action
				req.Status, req.OriginStatus = tc.status, tc.upstream
				obs.Kinds = []string{"sensitive-file"}
			})
			if r.Total != 1 || len(r.Incidents) != 1 || r.Severities[tc.severity] != 1 || r.Priorities[tc.level] != 1 {
				t.Fatalf("unexpected ratings %v %v", r.Severities, r.Priorities)
			}
			v := r.Incidents[0]
			if v.Severity != tc.severity || v.Priority != tc.level ||
				!strings.Contains(v.SeverityReason, tc.severityWhy) || !strings.Contains(v.PriorityReason, tc.priorityWhy) {
				t.Fatalf("severity %s %q, priority %s %q", v.Severity, v.SeverityReason, v.Priority, v.PriorityReason)
			}
			if (v.PhaseEvidence != nil) != (tc.level == high) || (len(r.Limits) > 0) != (tc.action == "block" && tc.upstream > 0) {
				t.Fatal("wrong origin evidence or coverage")
			}
		})
	}
}

func TestVisitRankUsesPriorityThenSeverity(t *testing.T) {
	first := Incident{Priority: high, Severity: low}
	second := Incident{Priority: medium, Severity: critical}
	third := Incident{Priority: medium, Severity: high, Matched: 100}
	if rank(first, second) >= 0 || rank(second, third) >= 0 || rank(third, second) <= 0 {
		t.Fatal("review order must prefer urgency, then severity, then corroboration")
	}
}

func TestBlockedRotationKeepsSeverity(t *testing.T) {
	rows := make([]candidate, 12)
	for i := range rows {
		r := request(i)
		r.IP = []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}[i%3]
		r.Point, r.Method, r.Path, r.Status, r.EdgeAction = "edge", "POST", "/login", 403, "block"
		rows[i].record = record(&r)
	}
	end, counts := newDistributedSearch(rows).longest("DISTRIBUTED-AUTH", 0, len(rows))
	if end != len(rows) {
		t.Fatal("eligible group missed")
	}
	var source group
	g, ok := source.matchGroup("DISTRIBUTED-AUTH", rows, counts)
	if !ok || g.Severity != high || g.Priority != low || !strings.Contains(g.Reason, "blocked at the edge") ||
		!strings.Contains(g.SeverityReason, "interleaved") || strings.Contains(g.SeverityReason, "blocked") {
		t.Fatal("group strength and edge outcome must remain distinct")
	}
	rows[11].record.EdgeAction = "allow"
	g, ok = source.matchGroup("DISTRIBUTED-AUTH", rows, counts)
	if !ok || g.Severity != high || g.Priority != high || strings.Contains(g.Reason, "blocked") {
		t.Fatal("partly allowed group misclassified")
	}
	if g.Blocked != 11 || g.Responses["denied"] != 12 || g.Evidence[2].Line != 12 || g.Evidence[2].EdgeAction != "allow" {
		t.Fatal("the exceptions must be visible in the evidence", g)
	}
}

func TestBehaviorPriorityUsesOnlyTheCitedResponse(t *testing.T) {
	for _, tc := range []struct {
		name, point string
		upstream    int
		want        string
	}{
		{"unknown server", "", 0, medium},
		{"edge only", "edge", 0, medium},
		{"upstream denial", "edge", 403, medium},
		{"verified upstream", "edge", 202, high},
		{"origin response", "origin", 0, high},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := exercise(21, func(i int, r *row, _ *signal) {
				r.Method, r.Path, r.Point, r.OriginStatus = "POST", "/notify", tc.point, tc.upstream
				if i == 20 {
					// An unrelated upstream 200 cannot promote a prior check.
					r.Path, r.OriginStatus = "/status", 200
				}
			})
			item := r.Incidents[0]
			if item.Priority != tc.want || item.Severity != high || !strings.Contains(item.PriorityReason, "MASS-SEND") {
				t.Fatalf("unexpected decision %s, %s", item.Priority, item.PriorityReason)
			}
			if tc.want == high {
				if item.PhaseEvidence == nil || item.PhaseEvidence.Line != 20 {
					t.Fatal("wrong priority evidence")
				}
			} else if item.PhaseEvidence != nil {
				t.Fatal("unrelated origin credited")
			}
		})
	}
}

func TestBehaviorFollowUpIsSelective(t *testing.T) {
	for _, tc := range []struct {
		n          int
		rule, want string
		set        func(i int, r *row)
	}{
		{50, "AUTH-FAIL", medium, func(i int, r *row) { r.Status = 401 }},
		{50, "SEQ-ENUM", medium, func(i int, r *row) { r.Path = "/api/orders/" + strconv.Itoa(i) }},
		{500, "API-HARVEST", medium, func(i int, r *row) { r.Path = "/api/item-" + strconv.Itoa(i) }},
		{200, "BULK-DOWNLOAD", medium, func(i int, r *row) { r.Path += "/item.pdf" }},
		{1, "EXFIL-VOLUME", medium, func(i int, r *row) { r.Size = 100_000_000 }},
		{1, "BIG-RESPONSE", low, func(i int, r *row) { r.Size = 10_000_000 }},
		{60, "HIGH-RATE", low, func(i int, r *row) {}},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			r := exercise(tc.n, func(i int, r *row, _ *signal) { tc.set(i, r) })
			item := r.Incidents[0]
			if find(r, tc.rule).ID == "" || item.Priority != tc.want || tc.want == medium && !strings.Contains(item.PriorityReason, tc.rule) {
				t.Fatalf("unexpected %s priority %s, %s", tc.rule, item.Priority, item.PriorityReason)
			}
		})
	}
}

func TestSingleMediaDownloadKeepsVolumeEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		n      int
		change func(*row, *signal)
	}{
		{"media", 1, func(*row, *signal) {}},
		{"data", 1, func(r *row, _ *signal) { r.Path = "/reports/export.csv" }},
		{"query", 1, func(r *row, _ *signal) { r.Query = "item=4" }},
		{"untrusted forwarding", 1, func(r *row, _ *signal) { r.Forwarded = "192.0.2.17" }},
		{"upstream conflict", 1, func(r *row, _ *signal) { r.Point = "edge"; r.OriginStatus = 403 }},
		{"different client", 1, func(_ *row, s *signal) { s.ClientType = "other" }},
		{"more activity", 2, func(*row, *signal) {}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := exercise(tc.n, func(i int, r *row, s *signal) {
				r.Path, r.Size, s.ClientType = "/files/recording.mp4", 150_000_000, "browser"
				tc.change(r, s)
			})
			v := d.Incidents[0]
			want := medium
			if tc.name == "media" {
				want = low
			}
			if v.Severity != medium || v.Priority != want || find(d, "EXFIL-VOLUME").ID == "" || strings.Contains(v.PriorityReason, "media file") != (want == low) {
				t.Fatal(v.Severity, v.Priority, v.PriorityReason)
			}
		})
	}
}
