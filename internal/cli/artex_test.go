package cli

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lucidbit/argus-scan/internal/triage"
)

func artexInput(t *testing.T, agent, path string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"timestamp": "2026-12-01T09:00:00Z", "ip": "192.0.2.7", "host": "app.test",
		"method": "GET", "path": path, "status": 200, "size": 123,
		"user_agent": agent, "observation_point": "origin",
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n"
}

func TestARTEXMarkersAreDefault(t *testing.T) {
	for _, tc := range []struct{ agent, token, reason string }{
		{"ARTEX-Assessment/1.0", "ARTEX-Assessment/1.0", "own label"},
		{"  ARTEX-Assessment/1.2.3-rc1 (test) ", "ARTEX-Assessment/1.2.3", "own label"},
		{"Mozilla/5.0 (spa-api-recon)", "(spa-api-recon)", "api-recon scripts"},
		{"Mozilla/5.0 (spa-api-recon spider)", "(spa-api-recon spider)", "api-recon scripts"},
		{"artex-enrich/1.0", "artex-enrich/1.0", "enrich probe"},
		{"artex-enrich/v1.2", "artex-enrich/v1.2", "enrich probe"},
		{"scopeweaver-enrich/1.0", "scopeweaver-enrich/1.0", "ScopeWeaver"},
		{"antifox/1.0", "antifox/1.0", "AntiFox"},
		{"antifox-enrich/1.0", "antifox-enrich/1.0", "AntiFox"},
	} {
		t.Run(tc.agent, func(t *testing.T) {
			code, out, diag := invoke(artexInput(t, tc.agent, "/"), "-", "--json", "--strict")
			var doc struct {
				Experimental bool `json:"experimental_ai"`
				Flagged      []json.RawMessage
				Triage       triage.Report
			}
			if diag != "" || json.Unmarshal([]byte(out), &doc) != nil || doc.Experimental || len(doc.Flagged) != 0 {
				t.Fatal("invalid default report", code, diag)
			}
			if code != 2 || doc.Triage.Total != 1 || len(doc.Triage.Incidents) != 1 {
				t.Fatal("missing single-request marker", code, doc.Triage)
			}
			v := doc.Triage.Incidents[0]
			if v.Severity != "low" || v.Priority != "low" || v.Matched != 0 || len(v.Checks) != 1 {
				t.Fatalf("marker alone was treated as an attack: %+v", v)
			}
			c := v.Checks[0]
			if c.ID != "ARTEX-UA" || !strings.Contains(c.Reason, tc.reason) || !strings.Contains(c.Reason, "can be imitated") ||
				c.Evidence.UserAgent != tc.token || c.Evidence.Line != 1 || c.Evidence.IP != "192.0.2.7" {
				t.Fatalf("missing marker evidence: %+v", c)
			}
		})
	}
}

func TestARTEXUnrelatedClients(t *testing.T) {
	for _, ua := range []string{
		"Artex-Sync/1.0", "artex-check/2.0", "ARTX/1.0", "ARTEX", "myartexclient/1.0", "artexture/1.0",
		"Mozilla/5.0 (https://artex.example.org/news)", "Mozilla/5.0", "curl/8.0", "normal/0.4",
		"norma/0.4", "NORMA/0.4", "norma/", "norma/any", "scopeweaver-news/1.0", "antifox/n/a",
		"artex-enrich/", "scopeweaver-enrich/", "ARTEX-Assessment/1invalid", "ARTEX-Assessment/1.0..2",
	} {
		t.Run(ua, func(t *testing.T) {
			d := reviewJSON(t, artexInput(t, ua, "/news"), 0, "--strict")
			if d.Read.Requests != 1 || d.Read.Partial || d.Triage.Total != 0 {
				t.Fatal("unexpected finding or incomplete coverage", d)
			}
		})
	}
	if d := reviewJSON(t, artexInput(t, "-", "/"), 3, "--strict"); !d.Read.Partial || d.Triage.Total != 0 {
		t.Fatal("missing header must reduce coverage without producing a finding")
	}
}

func TestARTEXCorroboration(t *testing.T) {
	input := artexInput(t, "norma/0.4", "/news") + artexInput(t, "norma/0.4", "/.env")
	code, out, diag := invoke(input, "-", "--plain")
	if code != 2 || diag != "" || !strings.Contains(strings.Join(strings.Fields(out), " "), "ARTEX-UA norma/0.4 <stdin>:2") {
		t.Fatal("marker should cite its own source line", out, diag)
	}
	for _, tc := range []struct {
		agent string
		want  bool
	}{
		{"Reader", false}, {"Artex-Sync/1.0", false}, {"artex-check/2.0", false},
		{"norma/any", false}, {"norma/0.4", true}, {"NORMA/0.4", true},
	} {
		t.Run(tc.agent, func(t *testing.T) {
			// A distinct request from the same IP must not implicate a shared client.
			input := artexInput(t, "norma/0.4", "/news") + artexInput(t, tc.agent, "/.env")
			d := reviewJSON(t, input, 2, "--strict")
			v := d.Triage.Incidents[0]
			var ids []string
			for _, c := range v.Checks {
				ids = append(ids, c.ID)
				if c.ID == "ARTEX-UA" && (c.Evidence.Line != 2 || c.Evidence.UserAgent != tc.agent || !strings.Contains(c.Reason, "other software")) {
					t.Fatalf("lost shared-client context: %+v", c)
				}
			}
			if v.Matched != 1 || v.Priority != "high" || v.Severity != "high" || !slices.Contains(ids, "REQUEST-SENSITIVE-FILE") ||
				!slices.Contains(ids, "TESTING-MARKER") || slices.Contains(ids, "ARTEX-UA") != tc.want {
				t.Fatal("changed request detection or wrong marker", ids)
			}
		})
	}
}

func TestARTEXEvidenceAcrossReports(t *testing.T) {
	const agent = "ARTEX-Assessment/1.0"
	input := artexInput(t, agent, "/.git/config")
	for _, mode := range []string{"--plain", "--details", "--json", "--jsonl", "--events"} {
		code, out, diag := invoke(input, "-", mode)
		if code != 2 || diag != "" || !strings.Contains(out, "ARTEX-UA") {
			t.Fatal("missing default marker in", mode, code, diag)
		}
		if mode != "--plain" && !strings.Contains(out, agent) {
			t.Fatal("missing matching header in", mode)
		}
	}
	dir := filepath.Join(t.TempDir(), "report")
	if code, _, diag := invoke(input, "-", "-o", dir); code != 2 || !strings.Contains(diag, "report written") {
		t.Fatal(code, diag)
	}
	load := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	html := load("report.html")
	for _, part := range []string{"ARTEX-UA · " + agent, "Client labels can be imitated"} {
		if !strings.Contains(html, part) {
			t.Fatal("HTML missing", part)
		}
	}
	rows, err := csv.NewReader(strings.NewReader(load("evidence.csv"))).ReadAll()
	if err != nil || len(rows) < 2 {
		t.Fatal("invalid evidence CSV", err)
	}
	found := false
	for _, row := range rows[1:] {
		values := map[string]string{}
		for i, name := range rows[0] {
			values[name] = row[i]
		}
		if values["rule"] == "ARTEX-UA" {
			found = true
			if values["user_agent"] != agent || values["line"] != "1" || values["client"] != "192.0.2.7" {
				t.Fatal("CSV lost matching evidence", values)
			}
		}
	}
	if !found {
		t.Fatal("CSV missing ARTEX-UA")
	}
}

func TestARTEXPreservesBehaviorAndRetention(t *testing.T) {
	const label = "ARTEX-Assessment/1.0"
	scanner := artexInput(t, "sqlmap/1.0", "/")
	marker := artexInput(t, label, "/")
	// Fill 499 of the 500 report slots with higher-priority visits.
	var prior strings.Builder
	for i := 1; i <= 499; i++ {
		prior.WriteString(strings.Replace(artexInput(t, "Reader", "/.env"), "192.0.2.7", fmt.Sprintf("2001:db8::%x", i), 1))
	}
	other := func(input string) string {
		return strings.ReplaceAll(input, "192.0.2.7", "192.0.2.8")
	}
	// With one slot, neither an earlier marker alone nor an extra marker
	// on a tied visit should displace the previous highest-ranked visit.
	for _, tc := range []struct{ input, ip string }{
		{marker + other(scanner), "192.0.2.8"},
		{scanner + other(marker+scanner), "192.0.2.7"},
	} {
		d := reviewJSON(t, prior.String()+tc.input, 3, "--strict")
		if d.Triage.Total != 501 || d.Triage.Omitted != 1 || len(d.Triage.Incidents) != 500 {
			t.Fatalf("unexpected retention: %d total, %d omitted", d.Triage.Total, d.Triage.Omitted)
		}
		if last := d.Triage.Incidents[499]; last.IP != tc.ip || last.Checks[0].ID != "SCANNER-LABEL" {
			t.Fatalf("existing alert displaced: %+v", last)
		}
	}
	checks := reviewJSON(t, marker+scanner, 2).Triage.Incidents[0].Checks
	if len(checks) != 2 || checks[0].ID != "SCANNER-LABEL" || checks[1].ID != "ARTEX-UA" {
		t.Fatal("marker displaced the primary rule", checks)
	}
	login := strings.Replace(artexInput(t, label, "/login"), `"GET"`, `"POST"`, 1)
	v := reviewJSON(t, login, 2).Triage.Incidents[0]
	if v.Priority != "low" || v.PhaseEvidence != nil || v.Matched != 0 {
		t.Fatal("a single login promoted a client marker", v)
	}
}

func TestARTEXConfiguredLimitAndEvents(t *testing.T) {
	const label = "ARTEX-Assessment/1.0"
	capOne := configFile(t, `{"max_visits":1}`)
	scanner := artexInput(t, "sqlmap/1.0", "/")
	marker := artexInput(t, label, "/")
	other := func(input string) string {
		return strings.ReplaceAll(input, "192.0.2.7", "192.0.2.8")
	}
	// With one slot, neither an earlier marker alone nor an extra marker
	// on a tied visit should displace the previous highest-ranked visit.
	for _, tc := range []struct{ input, ip string }{
		{marker + other(scanner), "192.0.2.8"},
		{scanner + other(marker+scanner), "192.0.2.7"},
	} {
		d := reviewJSON(t, tc.input, 3, "--config", capOne, "--strict")
		if d.Triage.Total != 2 || d.Triage.Omitted != 1 || len(d.Triage.Incidents) != 1 ||
			d.Triage.Incidents[0].IP != tc.ip || d.Triage.Incidents[0].Checks[0].ID != "SCANNER-LABEL" {
			t.Fatalf("existing alert displaced: %+v", d.Triage)
		}
	}
	code, out, diag := invoke(marker+scanner, "-", "--events")
	var event struct {
		Rule   string
		Checks []triage.Check
	}
	if code != 2 || diag != "" || json.NewDecoder(strings.NewReader(out)).Decode(&event) != nil ||
		event.Rule != "SCANNER-LABEL" || len(event.Checks) != 2 || event.Checks[1].ID != "ARTEX-UA" {
		t.Fatal("marker displaced the primary event rule", out, diag)
	}
}

func TestARTEXJoinedHeaderAndAllowlist(t *testing.T) {
	const label = "ARTEX-Assessment/1.0"
	edge := strings.Replace(edgeLine, "Example", label, 1)
	origin := strings.Replace(originLine, "Example", "-", 1)
	file := filepath.Join(t.TempDir(), "edge.log")
	if err := os.WriteFile(file, []byte(edge), 0600); err != nil {
		t.Fatal(err)
	}
	d := reviewJSON(t, origin, 2, file)
	if d.Read.Correlation.Joined != 1 || d.Read.Requests != 1 || len(d.Triage.Incidents) != 1 {
		t.Fatal("missing joined request")
	}
	checks := d.Triage.Incidents[0].Checks
	m := checks[len(checks)-1]
	e := m.Evidence
	if m.ID != "ARTEX-UA" || e.UserAgent != label || e.Edge == nil || !e.Edge.SuppliedAgent ||
		e.Edge.Where != "edge.log:1" || e.Edge.FileNumber == e.FileNumber || e.OriginStatus != 403 {
		t.Fatal("incorrect header or origin provenance", e)
	}
	allow := filepath.Join(t.TempDir(), "allow.txt")
	if err := os.WriteFile(allow, []byte("192.0.2.7\n"), 0600); err != nil {
		t.Fatal(err)
	}
	input := artexInput(t, label, "/") + strings.Replace(artexInput(t, "Reader", "/"), "192.0.2.7", "192.0.2.9", 1)
	code, out, diag := invoke(input, "-", "--allow", allow, "--json")
	if code != 0 || diag != "" || strings.Contains(out, label) || !strings.Contains(out, `"allowed_observations":1`) {
		t.Fatal("allowed traffic must be excluded without copying client metadata", code, diag)
	}
}

func TestARTEXEvidenceSafety(t *testing.T) {
	const label = "ARTEX-Assessment/1.0"
	const script = "(spa-api-recon spider)"
	const metadata = " (engagement=private-id) <example> \x1b\u202e contact@private.test ?token=private-value-123456"
	// Exercise both an explicit label and a script marker beyond 512 bytes.
	input := artexInput(t, label+metadata, "/") +
		strings.Replace(artexInput(t, "=private-data "+strings.Repeat("é", 1000)+" "+script+metadata, "/"), "192.0.2.7", "192.0.2.8", 1)
	check := func(name, data string) {
		t.Helper()
		if !strings.Contains(data, label) || !strings.Contains(data, script) {
			t.Fatalf("%s lost marker evidence", name)
		}
		for _, extra := range []string{"private", "engagement", "contact@", "example>", "é", "\x1b", "\u202e"} {
			if strings.Contains(data, extra) {
				t.Fatalf("%s copied unrelated header data %q", name, extra)
			}
		}
	}
	for _, args := range [][]string{
		{"--json"}, {"--jsonl"}, {"--events"}, {"--plain"}, {"--details"},
		{"--json", "--experimental=ai-assessment"}, {"--details", "--experimental=ai-assessment"},
	} {
		code, out, diag := invoke(input, append(args, "-")...)
		if code != 2 || diag != "" {
			t.Fatal(args, code, diag)
		}
		check(strings.Join(args, " "), out)
	}
	for _, mode := range []string{"--json", "--jsonl", "--plain", "--details"} {
		code, out, diag := invoke(input, "-", "--share", mode)
		if code != 2 || diag != "" {
			t.Fatal(mode, code, diag)
		}
		for _, private := range []string{"private-id", "ARTEX", "user_agent", "192.0.2.7", script} {
			if strings.Contains(out, private) {
				t.Fatal("shared report exposed", private)
			}
		}
	}
	dir := filepath.Join(t.TempDir(), "report")
	if code, _, diag := invoke(input, "-", "-o", dir); code != 2 {
		t.Fatal(code, diag)
	}
	for _, name := range []string{"report.html", "report.json", "evidence.csv"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		check(name, string(b))
	}
}
