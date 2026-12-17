package cli

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lucidbit/argus-scan/internal/detect"
	"github.com/lucidbit/argus-scan/internal/triage"
)

func TestDefaultAttackAttribution(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "review")
	code, out, diag := invoke("", fixture, "--json", "-o", dir)
	var doc struct {
		Findings []struct {
			ID string
			detect.Attribution
		}
		Triage triage.Report
	}
	if code != 2 || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Findings) != 19 || len(doc.Triage.Incidents) != 19 {
		t.Fatal("unexpected fixture report", code, diag)
	}
	load := func(file string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	rows, err := csv.NewReader(strings.NewReader(load("findings.csv"))).ReadAll()
	if err != nil || len(rows) != len(doc.Findings)+1 {
		t.Fatal("invalid findings CSV", err)
	}
	counts := map[string]int{}
	byIP := map[string]detect.Attribution{}
	for i, f := range doc.Findings {
		v := doc.Triage.Incidents[i]
		byIP[v.IP] = f.Attribution
		counts[f.Association]++
		fields := map[string]string{}
		for j, name := range rows[0] {
			fields[name] = rows[i+1][j]
		}
		if f.Attribution != v.Attribution || fields["id"] != f.ID || fields["association"] != f.Association ||
			fields["framework"] != f.Framework || fields["agent_confidence"] != f.AgentConfidence || fields["attribution_reason"] != f.AttributionReason {
			t.Fatalf("%s attribution differs between findings, triage and CSV", f.ID)
		}
		if f.Association != "unattributed" && (f.AgentConfidence == "" || f.AttributionReason == "") {
			t.Fatalf("%s is missing attribution evidence", f.ID)
		}
	}
	if counts["suspected-artex-attack"] != 4 || counts["suspected-ai-agent-attack"] != 6 || counts["unattributed"] != 9 {
		t.Fatal(counts)
	}
	// The two inferred ARTEX sequences have no ARTEX-UA check. The generic
	// agent has a cross-client timing hint that must never name a framework.
	for _, ip := range []string{"203.0.113.60", "203.0.113.70"} {
		if a := byIP[ip]; a.Framework != "ARTEX" || !strings.Contains(a.AttributionReason, "ARTEX probe sequence at access.log:") {
			t.Fatal(ip, a)
		}
	}
	if a := byIP["10.20.0.7"]; a.Association != "suspected-ai-agent-attack" || a.Framework != "" || a.AgentConfidence != "medium" {
		t.Fatal(a)
	}
	if a := byIP["203.0.113.31"]; a != (detect.Attribution{Association: "unattributed"}) {
		t.Fatal("label alone became an attack", a)
	}
	html := load("report.html")
	code, plain, diag := invoke("", fixture, "--plain", "--top", "19")
	if code != 2 || diag != "" {
		t.Fatal(code, diag)
	}
	for _, output := range []string{html, plain} {
		if strings.Count(output, "Suspected ARTEX attack") != 4 || strings.Count(output, "Suspected AI-agent attack") != 6 {
			t.Fatal("missing attack labels in the default report")
		}
	}
}

func TestAttributionRequiresMatchingRequestsInOneVisit(t *testing.T) {
	const ua = "ARTEX-Assessment/1.0 (engagement=private-example)"
	row := artexInput(t, ua, "/.env")
	two := row + row
	three := two + row
	routine := artexInput(t, ua, "/news")
	for _, path := range []string{"/register", "/mfa", "/login", "/mfa", "/coupon"} {
		routine += strings.Replace(artexInput(t, "Reader", path), `"GET"`, `"POST"`, 1)
	}
	// A label and an unrelated customer's successful account activity
	// can be grouped under one address. Neither supplies direct matches.
	for _, args := range [][]string{nil, {"--experimental=ai-assessment"}} {
		d := reviewJSON(t, routine, 2, args...)
		if v := d.Triage.Incidents[0]; v.Association != "unattributed" || v.Matched != 0 || v.Priority != "low" {
			t.Fatal("account activity turned a label into an attack", v)
		}
	}
	for _, input := range []string{
		two,
		two + strings.Replace(row, "09:00:00", "12:00:00", 1),
		two + strings.Replace(row, "app.test", "other.test", 1),
		two + strings.Replace(row, "origin", "edge", 1),
		strings.Repeat(artexInput(t, "Reader", "/.env"), 3),
	} {
		d := reviewJSON(t, input, 2)
		for _, v := range d.Triage.Incidents {
			if v.Association != "unattributed" {
				t.Fatalf("unexpected attribution for %s: %+v", input, v.Attribution)
			}
		}
	}
	d := reviewJSON(t, three, 2)
	v := d.Triage.Incidents[0]
	if v.Association != "suspected-artex-attack" || v.Framework != "ARTEX" || v.AgentConfidence != "high" ||
		v.Matched != 3 || v.Checks[len(v.Checks)-1].ID != "ARTEX-UA" {
		t.Fatal(v)
	}
	for _, mode := range []string{"--jsonl", "--events"} {
		code, out, diag := invoke(three, "-", mode)
		if code != 2 || diag != "" || strings.Contains(out, "private-example") {
			t.Fatal(mode, code, diag)
		}
		lines := strings.Split(strings.TrimSpace(out), "\n")
		if len(lines) != 2 {
			t.Fatal("expected only an incident and a summary", mode)
		}
		if mode == "--events" {
			var event struct {
				Rule string
				detect.Attribution
			}
			if json.Unmarshal([]byte(lines[0]), &event) != nil || event.Rule != v.Checks[0].ID || event.Attribution != v.Attribution {
				t.Fatal("stream changed the primary rule or attribution", event)
			}
		} else {
			var record struct{ Data detect.Attribution }
			if json.Unmarshal([]byte(lines[1]), &record) != nil || record.Data != v.Attribution {
				t.Fatal("missing attribution in JSON Lines", record)
			}
		}
	}
	code, out, diag := invoke(three, "-", "--share", "--json")
	if code != 2 || diag != "" || strings.Contains(out, "association") || strings.Contains(out, "ARTEX") {
		t.Fatal("aggregate exposed attribution", code, diag)
	}
}
