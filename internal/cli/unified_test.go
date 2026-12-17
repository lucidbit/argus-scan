package cli

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lucidbit/argus-scan/internal/triage"
)

func TestSingleInvestigation(t *testing.T) {
	quiet := strings.Split(demoLog, "\n")[0]
	for _, tc := range []struct {
		input, args string
		code        int
	}{
		{"", "--help", 0},
		{quiet, "- --json", 0},
		{demoLog, "- --json", 2},
		{demoLog, "--jsonl -", 2},
		{demoLog, "--plain --details -", 2},
		{demoLog, "--share --json -", 2},
		{demoLog + "bad\n", "- --json", 2},
		{demoLog + "bad\n", "- --json --strict", 3},
		{"bad", "- --json", 4},
		{"bad", "- --strict", 3},
		{"", "- --bad", 1},
	} {
		args := strings.Fields(tc.args)
		code, out, diag := invoke(tc.input, args...)
		if code != tc.code {
			t.Fatalf("%s exit %d want %d", tc.args, code, tc.code)
		}
		if tc.args == "--help" && (strings.Contains(out, "argus scan") || strings.Contains(out, "argus hunt") || strings.Contains(out, "[scan]")) {
			t.Fatal("help still offers separate workflows")
		}
		for _, legacy := range []string{"scan", "hunt"} {
			got, data, err := invoke(tc.input, append([]string{legacy}, args...)...)
			if got != code || data != out || err != diag {
				t.Errorf("prefix %q changed the result for %q", legacy, tc.args)
			}
		}
	}
}

func TestRatingsAcrossReports(t *testing.T) {
	var data strings.Builder
	for i := 0; i < 50; i++ {
		fmt.Fprintf(&data, loginLine, i)
	}
	dir := filepath.Join(t.TempDir(), "review")
	code, out, diag := invoke(data.String(), "-", "-o", dir, "--json")
	if code != 2 || !strings.Contains(diag, "report written") {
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
	type rating struct{ Level, Reason string }
	var doc struct {
		Triage   triage.Report
		Findings []struct{ Severity, Priority rating }
	}
	if load("report.json") != out || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Findings) != 1 || len(doc.Triage.Incidents) != 1 {
		t.Fatal("expected one consistent finding")
	}
	v, f := doc.Triage.Incidents[0], doc.Findings[0]
	if v.Severity != "high" || v.Priority != "low" || !strings.Contains(v.SeverityReason, "refusals") || !strings.Contains(v.PriorityReason, "blocked") ||
		f.Severity != (rating{v.Severity, v.SeverityReason}) || f.Priority != (rating{v.Priority, v.PriorityReason}) {
		t.Fatalf("incorrect finding %+v", f)
	}
	rows, err := csv.NewReader(strings.NewReader(load("findings.csv"))).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatal("findings table", err)
	}
	values := map[string]string{}
	for i, k := range rows[0] {
		values[k] = rows[1][i]
	}
	if values["severity"] != v.Severity || values["severity_reason"] != v.SeverityReason ||
		values["priority"] != v.Priority || values["reason"] != v.PriorityReason {
		t.Fatal("CSV ratings differ from JSON")
	}
	html := load("report.html")
	if !strings.Contains(html, "1 visit to review") || strings.Contains(html, "1 visits to review") {
		t.Error("wrong visit count in headline")
	}
	code, text, diag := invoke(data.String(), "-", "--plain", "--details")
	if code != 2 || diag != "" {
		t.Fatal(code, diag)
	}
	flat := strings.Join(strings.Fields(text), " ")
	for _, part := range []string{"Threat severity", "Investigation priority", v.SeverityReason, v.PriorityReason} {
		if !strings.Contains(html, part) || !strings.Contains(flat, part) {
			t.Errorf("missing %q", part)
		}
	}
	if !strings.Contains(flat, "Threat severity HIGH") || !strings.Contains(flat, "Investigation priority LOW") {
		t.Error("unlabeled ratings")
	}
	code, lines, diag := invoke(data.String(), "-", "--jsonl")
	var record struct {
		Type string
		Data triage.Incident
	}
	parts := strings.Split(strings.TrimSpace(lines), "\n")
	if code != 2 || diag != "" || len(parts) != 2 || json.Unmarshal([]byte(parts[1]), &record) != nil || record.Type != "incident" ||
		record.Data.Severity != v.Severity || record.Data.Priority != v.Priority || record.Data.SeverityReason != v.SeverityReason || record.Data.PriorityReason != v.PriorityReason {
		t.Fatal("JSON Lines ratings differ from JSON")
	}
}

func TestOutputDestinations(t *testing.T) {
	root := t.TempDir()
	for _, suffix := range []string{".json", ".jsonl", ".txt"} {
		path := filepath.Join(root, "report"+suffix)
		code, out, diag := invoke(demoLog, "-", "--plain", "-o", path)
		if code != 2 || out != "" || !strings.Contains(diag, "report written") {
			t.Fatal(suffix, code, diag)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		what := "--" + suffix[1:]
		if suffix == ".txt" {
			what = "--plain"
		}
		rc, stdout, stderr := invoke(demoLog, "-", what)
		if rc != code || stderr != "" || stdout != string(b) {
			t.Errorf("file and stdout differ for %s", suffix)
		}
	}
	for _, prefix := range []string{"", "scan", "hunt"} {
		dir := filepath.Join(root, "bundle-"+prefix)
		args := []string{"-", "--json", "-o", dir}
		if prefix != "" {
			args = append([]string{prefix}, args...)
		}
		code, out, diag := invoke(demoLog, args...)
		b, err := os.ReadFile(filepath.Join(dir, "report.json"))
		if err != nil || code != 2 || !json.Valid(b) || string(b) != out || !strings.Contains(diag, "report written") {
			t.Errorf("bundle for %q", prefix)
		}
	}
	for _, args := range [][]string{{"-", "-o", "duplicate", "-o", "other"}, {"-", "--jsonl", "-o", "data.json"}, {"-", "-o", "data.jsonl", "--json"}} {
		if code, _, _ := invoke(demoLog, args...); code != 1 {
			t.Fatalf("ambiguous output accepted %q", args)
		}
	}
}

func TestRotationOnlyIsOneFinding(t *testing.T) {
	var input strings.Builder
	for i := 0; i < 12; i++ {
		fmt.Fprintf(&input, "192.0.2.%d - - [15/Dec/2026:09:00:%02d +0000] \"GET /api/orders/%d HTTP/1.1\" 200 98 \"-\" \"TestClient\"\n", i%3+1, i, i+100)
	}
	code, out, diag := invoke(input.String(), "-", "--json")
	var doc struct {
		Triage   triage.Report
		Findings []struct {
			ID                 string
			Severity, Priority struct{ Level, Reason string }
		}
	}
	if code != 2 || diag != "" || json.Unmarshal([]byte(out), &doc) != nil || doc.Triage.Total != 0 || len(doc.Triage.Rotations) != 1 || len(doc.Findings) != 1 {
		t.Fatal("a rotation group alone must count as a finding")
	}
	g, f := doc.Triage.Rotations[0], doc.Findings[0]
	if f.ID != "R-0001" || f.Severity.Level != "high" || f.Priority.Level != "high" ||
		g.Severity != f.Severity.Level || g.Priority != f.Priority.Level || g.Reason != f.Priority.Reason || g.SeverityReason != f.Severity.Reason ||
		len(doc.Triage.Severities) != 0 || len(doc.Triage.Priorities) != 0 {
		t.Fatal("inconsistent group rating or duplicated counts")
	}
}

func TestSharedRatingCounts(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "summary")
	code, out, diag := invoke(demoLog, "-", "--share", "--json", "-o", dir)
	var s struct{ Severities, Priorities map[string]int }
	if code != 2 || diag != "" || json.Unmarshal([]byte(out), &s) != nil || s.Severities["high"] != 1 || s.Severities["medium"] != 1 || s.Priorities["medium"] != 2 {
		t.Fatal("shared ratings must describe two visits independently of the rotation group")
	}
	b, err := os.ReadFile(filepath.Join(dir, "summary.csv"))
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(string(b))).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatal("summary table", err)
	}
	values := map[string]string{}
	for i, k := range rows[0] {
		values[k] = rows[1][i]
	}
	if values["severity_high"] != "1" || values["severity_medium"] != "1" || values["priority_medium"] != "2" || values["possible_rotation_groups"] != "1" {
		t.Fatal("incorrect rating totals in shared CSV")
	}
}

func retentionInput(visits, groups int) string {
	var input strings.Builder
	for i := 0; i < visits; i++ {
		fmt.Fprintf(&input, `shop.test 2001:db8::%x - - [15/Dec/2026:09:00:00 +0000] "GET /newsletter HTTP/1.1" 200 98 "-" "TestClient"`+"\n", i+1)
	}
	for n := 0; n < groups; n++ {
		for i := 0; i < 12; i++ {
			fmt.Fprintf(&input, `app%d.test 192.0.2.%d - - [15/Dec/2026:09:00:%02d +0000] "GET /api/orders/%d HTTP/1.1" 200 98 "-" "TestClient"`+"\n", n, i%3+1, i, i+100)
		}
	}
	return input.String()
}

func TestReportRetentionBoundaries(t *testing.T) {
	for _, tc := range []struct {
		visits, groups, exit int
	}{
		{500, 100, 2},
		{501, 100, 3},
		{500, 101, 3},
	} {
		t.Run(fmt.Sprintf("%d-visits-%d-groups", tc.visits, tc.groups), func(t *testing.T) {
			input := retentionInput(tc.visits, tc.groups)
			dir := filepath.Join(t.TempDir(), "bundle")
			args := []string{"-", "--keyword", "newsletter", "--strict"}
			code, out, diag := invoke(input, append(args, "--json", "-o", dir)...)
			var doc struct {
				Triage   triage.Report
				Findings []json.RawMessage
			}
			if code != tc.exit || json.Unmarshal([]byte(out), &doc) != nil {
				t.Fatalf("exit %d, want %d, %s", code, tc.exit, diag)
			}
			r := doc.Triage
			if r.Total != tc.visits || r.Omitted != tc.visits-500 || len(r.Incidents) != 500 ||
				r.RotationTotal != tc.groups || r.RotationOmitted != tc.groups-100 || len(r.Rotations) != 100 || len(doc.Findings) != 600 || len(r.Limits) > 0 {
				t.Fatalf("unexpected retention, visits %d (-%d), groups %d (-%d), limits %v", r.Total, r.Omitted, r.RotationTotal, r.RotationOmitted, r.Limits)
			}
			page, err := os.ReadFile(filepath.Join(dir, "report.html"))
			if err != nil {
				t.Fatal(err)
			}
			html := string(page)
			if !strings.Contains(html, fmt.Sprintf("%d visits to review · %d possible IP rotation groups", tc.visits, tc.groups)) ||
				strings.Contains(html, "1 lower-ranked visit omitted") != (tc.visits > 500) ||
				strings.Contains(html, "1 lower-ranked rotation group omitted") != (tc.groups > 100) {
				t.Fatal("HTML totals or omissions differ from the full report")
			}
			if tc.groups <= 100 {
				return
			}
			type counts struct {
				Total   int `json:"rotation_groups"`
				Omitted int `json:"rotation_omitted"`
			}
			_, lines, _ := invoke(input, append(args, "--jsonl")...)
			var stream struct{ Data counts }
			if json.NewDecoder(strings.NewReader(lines)).Decode(&stream) != nil || stream.Data != (counts{101, 1}) || strings.Count(lines, `"type":"rotation"`) != 100 {
				t.Fatal("JSON Lines lost omitted groups")
			}
			var shared counts
			_, summary, _ := invoke(input, append(args, "--share", "--json", "-o", dir+"-shared")...)
			if json.Unmarshal([]byte(summary), &shared) != nil || shared != stream.Data {
				t.Fatal("shared counts differ from JSON Lines")
			}
			table, err := os.ReadFile(filepath.Join(dir+"-shared", "summary.csv"))
			if err != nil {
				t.Fatal(err)
			}
			rows, err := csv.NewReader(strings.NewReader(string(table))).ReadAll()
			if err != nil || len(rows) != 2 || rows[1][2] != "101" || rows[1][len(rows[1])-1] != "1" {
				t.Fatal("shared CSV lost omitted groups")
			}
			_, plain, _ := invoke(input, append(args, "--plain", "--top", "101")...)
			if !strings.Contains(plain, "Showing 100 of 101 groups") || !strings.Contains(plain, "1 lower-ranked rotation group omitted") {
				t.Fatal("text lost omitted groups")
			}
		})
	}
}
