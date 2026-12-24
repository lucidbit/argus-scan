package cli

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lucidbit/argus-scan/internal/hunt"
)

const examples = "../../docs/design/rule-packs/example/"
const team = examples + "rules"
const source = examples + "logs"

func ruleRead(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type summary struct {
	hunt.Result
	Complete bool   `json:"complete"`
	RunID    string `json:"run_id"`
	Type     string `json:"type"`
	Read     struct {
		Partial bool `json:"partial"`
	} `json:"read"`
}

func parseMatches(t *testing.T, s string) ([]hunt.Record, summary) {
	t.Helper()
	var sum summary
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	if !strings.HasSuffix(s, "\n") || json.Unmarshal([]byte(lines[len(lines)-1]), &sum) != nil || sum.Type != "summary" || !sum.Complete || sum.RunID == "" {
		t.Fatalf("missing final summary %.220s", s)
	}
	var records []hunt.Record
	seen := map[string]bool{}
	hits := 0
	for _, line := range lines[:len(lines)-1] {
		var r hunt.Record
		if err := json.Unmarshal([]byte(line), &r); err != nil || r.Schema != hunt.MatchSchema || r.Type != "match" || r.RunID != sum.RunID || r.ID == "" || seen[r.ID] || len(r.Hits) == 0 || len(r.Observations) == 0 {
			t.Fatalf("bad match %v %.400s", err, line)
		}
		seen[r.ID] = true
		for i, h := range r.Hits {
			if h.ID == "" || i > 0 && h.ID <= r.Hits[i-1].ID {
				t.Fatalf("duplicate or unordered hit %v", r.Hits)
			}
		}
		hits += len(r.Hits)
		records = append(records, r)
	}
	c := sum.Counts
	if c.Hits != hits || c.Matching != len(records) || c.Leads != c.Overlap+c.OptionalOnly || c.Matching != c.Leads+c.NativeOnly || c.Requests != c.Selected-c.Allowed-c.Joined {
		t.Fatalf("bad counts %+v", c)
	}
	for _, cov := range sum.Coverage {
		if cov.Matches+cov.Miss+cov.Unknown != c.Requests {
			t.Fatal(cov)
		}
	}
	if sum.Partial != (sum.Read.Partial || sum.RulesPartial) {
		t.Fatal("partial flags do not agree")
	}
	// Match streams follow scan order. Reports prioritize direct responses.
	slices.SortFunc(records, func(a, b hunt.Record) int { return a.Timestamp.Compare(b.Timestamp) })
	return records, sum
}

func TestRulesPathCompatibility(t *testing.T) {
	// A successful help response in place of a scan can hide findings.
	prev, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	if err = os.Chdir(d); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chdir(prev); err != nil {
			t.Fatal(err)
		}
	}()
	if code, out, _ := invoke("", "rules"); code != 1 || !strings.Contains(out, "argus rules list") {
		t.Fatal("a missing log path or subcommand should not report success", code)
	}
	if err := os.Mkdir("rules", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("rules", "access.log"), []byte(demoLog), 0600); err != nil {
		t.Fatal(err)
	}
	for _, flags := range [][]string{nil, {"--json"}, {"--strict", "--plain"}, {"--events"}} {
		a, out, diag := invoke("", append([]string{"rules"}, flags...)...)
		b, want, _ := invoke("", append([]string{"scan", "rules"}, flags...)...)
		if a != 2 || a != b || out != want {
			t.Fatalf("%v returned %d instead of scan (code %d) %s", flags, a, b, diag)
		}
	}
	for _, args := range [][]string{{"rules", "--help"}, {"rules", "list"}, {"rules", "explain", "web/trace-response"}} {
		if code, out, diag := invoke("", args...); code != 0 || out == "" {
			t.Fatal(args, code, diag)
		}
	}
}

func TestCloudFrontMissingQuery(t *testing.T) {
	header := "#Fields: date time c-ip cs-method x-host-header cs-uri-stem sc-status sc-bytes cs(User-Agent)"
	line := "2026-01-01 00:00:00 192.0.2.1 GET reports.example.test /internal/export 200 256 Browser"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "one.json"), hunt.Starter, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		field, value string
		code         int
	}{{"", "", 4}, {" cs-uri-query", " -", 0}, {" cs-uri-query", " all=1", 2}} {
		input := header + tc.field + "\n" + line + tc.value + "\n"
		code, out, diag := invoke(input, "-", "--rules", dir, "--matches")
		if code != tc.code {
			t.Fatal(tc, code, diag)
		}
		_, s := parseMatches(t, out)
		if s.RulesPartial != (tc.code == 4) || s.Read.Partial {
			t.Fatal(s)
		}
	}
}

func TestRuleCoverageAndExit(t *testing.T) {
	for _, tc := range []struct {
		path                           string
		normal, strict, n, hits, leads int
		read, unavailable              bool
		coverage                       [2][3]int
	}{
		{"logs", 2, 3, 4, 4, 3, true, false, [2][3]int{{3, 1, 0}, {1, 1, 2}}},
		{"logs/edge.ndjson", 2, 3, 3, 3, 3, true, true, [2][3]int{{3, 0, 0}, {0, 0, 3}}},
		{"coverage/limited.ndjson", 4, 3, 1, 0, 0, false, true, [2][3]int{{0, 0, 1}, {0, 0, 1}}},
		{"coverage/checked.ndjson", 0, 0, 1, 0, 0, false, false, [2][3]int{{0, 1, 0}, {0, 1, 0}}},
	} {
		t.Run(tc.path, func(t *testing.T) {
			args := []string{examples + tc.path, "--rules", team, "--matches"}
			code, out, diag := invoke("", args...)
			if code != tc.normal {
				t.Fatal(code, diag)
			}
			records, s := parseMatches(t, out)
			if tc.path == "logs" {
				for i, id := range []string{"1:2", "2:1", "1:3"} {
					var rec hunt.Record
					if json.Unmarshal([]byte(strings.Split(out, "\n")[i]), &rec) != nil || rec.ID != id {
						t.Fatal("expected scan order", i, id, rec.ID)
					}
				}
			}
			if c := s.Counts; c.Requests != tc.n || c.Hits != tc.hits || c.Leads != tc.leads || c.Visits != 0 || c.Groups != 0 || s.RulesPartial != tc.unavailable || s.Read.Partial != tc.read {
				t.Fatalf("%+v", s)
			}
			for i, cov := range s.Coverage {
				if [3]int{cov.Matches, cov.Miss, cov.Unknown} != tc.coverage[i] {
					t.Fatal(cov)
				}
			}
			if tc.path == "logs" {
				if s.Counts.Joined != 1 || len(records[0].Observations) != 2 || records[0].Review != "origin_recorded" || records[1].Review != "edge_only" || records[2].Review != "blocked" {
					t.Fatal(records)
				}
			}
			if code, _, diag := invoke("", append(args, "--strict")...); code != tc.strict {
				t.Fatal(code, diag)
			}
		})
	}
}

func TestHuntReports(t *testing.T) {
	root := t.TempDir()
	dest := filepath.Join(root, "private")
	args := []string{source, "--rules", team}
	if code, out, diag := invoke("", append(args, "--matches", "--timeline", "-o", dest)...); code != 2 || out != "" {
		t.Fatal(code, diag)
	}
	if code, _, diag := invoke("", "verify", dest); code != 0 {
		t.Fatal(code, diag)
	}
	read := func(f string) string { return ruleRead(t, filepath.Join(dest, f)) }
	records, s := parseMatches(t, read("matches.jsonl"))
	var doc struct {
		Hunt       hunt.Result `json:"hunt"`
		Provenance struct {
			Outputs []struct {
				Name string `json:"name"`
			} `json:"outputs"`
		} `json:"provenance"`
	}
	if err := json.Unmarshal([]byte(read("report.json")), &doc); err != nil || doc.Hunt.Counts != s.Counts || len(doc.Hunt.Endpoints) != 1 || doc.Hunt.Endpoints[0].Clients != 2 || !reflect.DeepEqual(doc.Hunt.Endpoints[0].Examples, records) {
		t.Fatal(err, doc.Hunt.Counts)
	}
	found := false
	for _, o := range doc.Provenance.Outputs {
		if o.Name == "matches.jsonl" {
			found = true
		}
	}
	if !found {
		t.Fatal("missing matches in provenance")
	}
	for file, n := range map[string]int{"leads.csv": 2, "rules.csv": 3, "findings.csv": 1} {
		if rows, err := csv.NewReader(strings.NewReader(read(file))).ReadAll(); err != nil || len(rows) != n {
			t.Fatal(file, rows, err)
		}
	}
	html := read("report.html")
	for _, want := range []string{"3 requests to review on 1 endpoint", "Verify the original records", "matches.jsonl", "Blocked by edge", "edge.ndjson", "origin.ndjson", "Rule coverage", "Unsigned draft"} {
		if !strings.Contains(html, want) {
			t.Errorf("missing %q", want)
		}
	}
	if code, out, _ := invoke("", append(args, "--plain")...); code != 2 || !strings.Contains(out, "3 requests on 1 endpoint") || strings.Contains(out, "No rule matched") {
		t.Fatal(code, out)
	}
	for _, mode := range []string{"--events", "--jsonl"} {
		if code, out, _ := invoke("", append(args, mode)...); code != 2 || !strings.Contains(out, "\"lead_requests\":3") || strings.Count(out, "\n") != 1 {
			t.Fatalf("%s %d %.200s", mode, code, out)
		}
	}
	single := filepath.Join(root, "stream.jsonl")
	if code, out, diag := invoke("", append(args, "--matches", "-o", single)...); code != 2 || out != "" {
		t.Fatal(code, diag)
	}
	if code, _, diag := invoke("", "verify", single); code != 0 {
		t.Fatal(code, diag)
	}
	if code, _, _ := invoke("", append(args, "--matches", "-o", dest)...); code != 1 {
		t.Fatal("reused destination")
	}
	if err := os.WriteFile(filepath.Join(dest, "matches.jsonl"), []byte("truncated"), 0600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := invoke("", "verify", dest); code != 1 {
		t.Fatal("modified stream verified")
	}
}

func TestReviewGuidance(t *testing.T) {
	for _, tc := range []struct {
		args  []string
		ends  int
		wants []string
	}{
		{[]string{"demo", "--profile", "hunt"}, 1, []string{"Built-in synthetic demo", "--details", "demo line 1"}},
		{[]string{"demo", "--profile", "hunt", "--details"}, 3, []string{"Ordinary use", "Limits"}},
		{[]string{"demo", "--profile", "hunt", "--details", "--top", "2"}, 2, []string{"Showing 2 of 3 endpoints", "leads.csv", "Showing 2 of 3 rule results"}},
		{[]string{source, "--rules", team}, 1, []string{"5 of 5 source records", "--details"}},
		{[]string{examples + "coverage/limited.ndjson", "--rules", team}, 0, []string{"See the request review", "query", "request target"}},
	} {
		code, out, diag := invoke("", append(tc.args, "--plain")...)
		if (code != 0 && code != 2 && code != 4) || strings.Count(out, "  Endpoint   ") != tc.ends {
			t.Fatal(tc.args, code, out, diag)
		}
		for _, want := range tc.wants {
			if !strings.Contains(strings.Join(strings.Fields(out), " "), want) {
				t.Errorf("missing %q in %s", want, out)
			}
		}
	}
	if code, out, diag := invoke("", source, "--rules", team, "--share"); code != 2 || !strings.HasPrefix(out, "Argus") || !strings.Contains(out, "3 lead requests") || strings.Count(out, "Partial coverage") != 1 {
		t.Fatal(code, out, diag)
	}
}

func TestPrivateReadFailures(t *testing.T) {
	var data bytes.Buffer
	z := gzip.NewWriter(&data)
	if _, err := io.WriteString(z, ruleRead(t, examples+"coverage/checked.ndjson")); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "private-sample.log.gz")
	if err := os.WriteFile(file, data.Bytes()[:data.Len()-5], 0600); err != nil {
		t.Fatal(err)
	}
	check := []string{"rules", "check", team, "--logs", file, "--strict"}
	if code, out, diag := invoke("", check...); code != 3 || !strings.Contains(out, "private-sample.log.gz") || !strings.Contains(out, "unexpected EOF") {
		t.Fatal(code, out, diag)
	}
	for _, args := range [][]string{append(check, "--json"), {file, "--rules", team, "--matches", "--strict"}} {
		code, out, diag := invoke("", args...)
		var summary struct {
			Read struct {
				Partial bool              `json:"partial"`
				Errors  map[string]string `json:"errors"`
			} `json:"read"`
		}
		if code != 3 || json.Unmarshal([]byte(out), &summary) != nil || !summary.Read.Partial || summary.Read.Errors[file] != "unexpected EOF" {
			t.Fatal(code, out, diag)
		}
	}
	if code, out, diag := invoke("", file, "--rules", team, "--share", "--json"); code != 4 || strings.Contains(out+diag, "private-sample") || strings.Contains(out+diag, "unexpected EOF") || !strings.Contains(out, `"file_errors":1`) {
		t.Fatal(code, out, diag)
	}
}

func TestManyRulesOnOneRequest(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "team")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 5; i++ {
		data := strings.Replace(string(hunt.Starter), "acme/export-all", fmt.Sprintf("acme/check-%d", i), 1)
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("check-%d.json", i)), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	log := strings.Replace(ruleRead(t, examples+"coverage/checked.ndjson"), "all=10", "all=1", 1)
	args := []string{"-", "--rules", dir, "--top", "1", "--keyword", "export"}
	code, out, diag := invoke(log, append(args, "--plain")...)
	if code != 2 || strings.Count(out, "  Matched   ") != 1 || !strings.Contains(out, "4 more rules") || !strings.Contains(out, "--top 5") {
		t.Fatal(code, out, diag)
	}
	dest := filepath.Join(root, "report")
	if code, _, diag := invoke(log, append(args, "--matches", "-o", dest)...); code != 2 {
		t.Fatal(code, diag)
	}
	html := ruleRead(t, filepath.Join(dest, "report.html"))
	if strings.Count(html, `class="advice"`) != 5 || !strings.Contains(html, "Show 2 more matching rules") || !strings.Contains(html, "Core check") || !strings.Contains(html, "stdin · line 1") {
		t.Fatal("missing source, hits or expansion control")
	}
	rows, s := parseMatches(t, ruleRead(t, filepath.Join(dest, "matches.jsonl")))
	if len(rows) != 1 || len(rows[0].Hits) != 6 || s.Counts.LeadHits != 5 || s.Counts.Overlap != 1 {
		t.Fatal(s.Counts)
	}
}

func TestEmptyReviewReasons(t *testing.T) {
	root := t.TempDir()
	allow := filepath.Join(root, "allow.txt")
	if err := os.WriteFile(allow, []byte("192.0.2.0/24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	line := ruleRead(t, examples+"coverage/checked.ndjson")
	for _, tc := range []struct {
		label, rows, want string
		filter            []string
	}{
		{"empty", "", "empty or unreadable files", nil},
		{"bad", "unrecognized line\n", "skipped lines", nil},
		{"allowed", line, "All selected requests were allowlisted", []string{"--allow", allow}},
		{"host", line, "No requests matched --app", []string{"--app", "other.test"}},
		{"date", line, "selected UTC time window", []string{"--since", "2026-12-01"}},
		{"both", line, "No requests passed both filters", []string{"--since", "2026-12-01", "--app", "other.test"}},
	} {
		t.Run(tc.label, func(t *testing.T) {
			args := append([]string{"-", "--rules", team, "--plain"}, tc.filter...)
			code, out, diag := invoke(tc.rows, args...)
			if code != 4 || strings.Contains(out, "no supported records") || !strings.Contains(strings.Join(strings.Fields(out), " "), tc.want) {
				t.Fatal(code, out, diag)
			}
			dest := filepath.Join(root, tc.label)
			code, _, diag = invoke(tc.rows, append(args, "-o", dest, "--strict")...)
			if code != 3 || !strings.Contains(ruleRead(t, filepath.Join(dest, "report.html")), tc.want) {
				t.Fatal(code, diag)
			}
			code, out, diag = invoke(tc.rows, append([]string{"rules", "check", team, "--logs", "-", "--strict"}, tc.filter...)...)
			if code != 3 || !strings.Contains(out, tc.want) {
				t.Fatal(code, out, diag)
			}
		})
	}
}

func TestSyntheticReportLabels(t *testing.T) {
	path := filepath.Join(t.TempDir(), "demo.txt")
	if code, _, diag := invoke("", "demo", "--profile", "hunt", "-o", path); code != 0 {
		t.Fatal(code, diag)
	}
	if data := ruleRead(t, path); !strings.Contains(data, "Built-in synthetic demo") || strings.Contains(data, "standard input") {
		t.Fatal(data)
	}
	args := []string{"demo", "--profile", "hunt", "--share"}
	if code, out, diag := invoke("", args...); code != 0 || !strings.Contains(out, "Synthetic demo") {
		t.Fatal(code, out, diag)
	}
	dir := filepath.Join(t.TempDir(), "summary")
	if code, _, diag := invoke("", append(args, "-o", dir)...); code != 0 {
		t.Fatal(code, diag)
	}
	for file, tag := range map[string]string{"report.json": `"synthetic":true`, "report.html": "SYNTHETIC DEMO", "summary.csv": "synthetic"} {
		data := ruleRead(t, filepath.Join(dir, file))
		if !strings.Contains(data, tag) || strings.Contains(data, "service.example.test") {
			t.Fatal(file)
		}
	}
}

func TestRulesPrivacy(t *testing.T) {
	row := strings.Replace(strings.Split(ruleRead(t, source+"/edge.ndjson"), "\n")[0], "format=csv", "token=VERYPRIVATE", 1) + "\n"
	if code, out, diag := invoke(row, "-", "--rules", team, "--matches"); code != 2 || strings.Contains(out+diag, "VERYPRIVATE") || strings.Contains(out, "format=") || strings.Contains(out, "all=1") {
		t.Fatal(code, diag)
	}
	dest := filepath.Join(t.TempDir(), "public")
	if code, out, diag := invoke("", "--share", source, "--rules", team, "-o", dest); code != 2 || out+diag != "" {
		t.Fatal(code, out, diag)
	}
	files, err := os.ReadDir(dest)
	if err != nil || len(files) != 3 {
		t.Fatal(err, files)
	}
	for _, f := range files {
		text := ruleRead(t, filepath.Join(dest, f.Name()))
		for _, bad := range []string{"acme", "192.0.", "edge.ndjson", "internal/export", "export-all", "Acme", "SHA-256", "matches.jsonl", "review/report", "reports.example"} {
			if strings.Contains(text, bad) {
				t.Error("share leaked", bad, f.Name())
			}
		}
		if !strings.Contains(text, "3") {
			t.Fatal("missing aggregate")
		}
	}
	for _, extra := range [][]string{{"--share"}, {"--json"}, {"--jsonl"}, {"--events"}, {"-o", "x.txt"}, {"-o", "x.json"}} {
		if code, out, diag := invoke("", append([]string{source, "--matches"}, extra...)...); code != 1 || out != "" || strings.Contains(diag, source) {
			t.Error(extra, code, diag)
		}
	}
}

func TestMatchesAcrossRetention(t *testing.T) {
	var data strings.Builder
	for i := 0; i < 560; i++ {
		for j := 0; j < 2; j++ {
			fmt.Fprintf(&data, `{"time":"2026-06-03T09:14:02Z","ip":"192.0.%d.%d","host":"reports.example.test","method":"GET","path":"/internal/export","query":"all=1","status":200,"bytes":1572864,"observation_point":"origin","user_agent":"Example"}`+"\n", i/200, i%200+1)
		}
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "authorized.txt")
	if err := os.WriteFile(file, []byte("192.0.0.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, diag := invoke(data.String(), "-", "--keyword", "export", "--matches", "--rules", team, "--allow", file, "--ip", "192.0.0.1")
	if code != 2 {
		t.Fatal(code, diag)
	}
	_, sum := parseMatches(t, out)
	if c := sum.Counts; c.Requests != 1118 || c.Hits != 3354 || c.Overlap != 1118 || c.Allowed != 2 || c.Visits != 559 {
		t.Fatal(c)
	}
}

func TestExplanationUsesSelectedSource(t *testing.T) {
	for _, tc := range []struct {
		args  []string
		code  int
		wants []string
	}{
		{[]string{team, "acme/typo"}, 1, []string{"acme/export-all", "acme/export-large"}},
		{[]string{team, "acme/export-all"}, 0, []string{"All rows requested", "Example 1 of 7", "Ordinary use", "Next check"}},
		{[]string{team, "acme/export-all", "--example", "3"}, 0, []string{"miss", "rule out a match"}},
		{[]string{team, "acme/export-all", "--example", "7"}, 0, []string{"unknown", "repeated key"}},
		{[]string{"web/remote-file-change"}, 0, []string{"method equals MOVE", "method equals COPY", "origin.status equals 204"}},
		{[]string{"web/trace-response"}, 0, []string{"Origin recorded", "method equals TRACE", "origin.status between 200 and 299", "origin.bytes at least 1", "catch_all is false"}},
	} {
		code, out, diag := invoke("", append([]string{"rules", "explain"}, tc.args...)...)
		if code != tc.code || strings.Contains(out+diag, "all=1") {
			t.Fatal(code, out, diag)
		}
		for _, want := range tc.wants {
			if !strings.Contains(out+diag, want) {
				t.Fatal(want, out, diag)
			}
		}
	}
}

func TestRuleComparisonAllRows(t *testing.T) {
	before := team + "/export-all.json"
	after := examples + "variants/origin-required/export-all.json"
	code, out, diag := invoke("", "rules", "diff", before, after, "--json")
	if code != 0 || !strings.Contains(out, `"logs_checked":false`) || !strings.Contains(out, `"change":"modified"`) {
		t.Fatal(code, out, diag)
	}
	for _, key := range []string{"in_scope", "match", "unknown", "matched_before", "lost", "gained", "transitions", "examples_omitted", "result"} {
		if strings.Contains(out, `"`+key+`":`) {
			t.Fatalf("content-only diff includes %s", key)
		}
	}
	code, out, diag = invoke("", "rules", "diff", before, after, "--logs", source, "--json", "--strict")
	if code != 3 || !strings.Contains(out, `"match_to_unknown":2`) || !strings.Contains(out, `"lost":2`) {
		t.Fatalf("%d %.240s %s", code, out, diag)
	}
	if strings.Contains(out, `"hits":null`) || strings.Contains(out, `"schema":""`) || strings.Contains(out, `"run_id":""`) || strings.Contains(out, `"type":""`) || !strings.Contains(out, `"hits":[]`) || !strings.Contains(out, `"review":"blocked"`) {
		t.Fatal("missing or invalid changed-request data", out)
	}
	line := ruleRead(t, examples+"coverage/checked.ndjson")
	other := strings.ReplaceAll(strings.ReplaceAll(line, "all=10", "all=1"), "192.0.2.", "192.0.1.")
	code, out, diag = invoke(strings.Repeat(line, 10000)+other, "rules", "diff", before, examples+"variants/path-only/export-all.json", "--logs", "-", "--json")
	if code != 0 || !strings.Contains(out, `"requests":10001`) || !strings.Contains(out, `"miss_to_match":10000`) {
		t.Fatalf("%d %.250s %s", code, out, diag)
	}
	code, out, diag = invoke(strings.Repeat(other, 10000)+line, "rules", "diff", before, examples+"variants/path-only/export-all.json", "--logs", "-", "--json")
	if code != 0 || !strings.Contains(out, `"miss_to_match":1,`) || !strings.Contains(out, `"line":10001`) {
		t.Fatalf("%d %.220s %s", code, out, diag)
	}
	if code, out, _ := invoke("", "rules", "explain", team, "acme/export-all", "--example", "7"); code != 0 || !strings.Contains(out, "unknown") || !strings.Contains(out, "parameter") {
		t.Fatal(code, out)
	}
}

func TestRuleAuthoring(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "team")
	prefix := filepath.Join(root, "acme")
	pack := prefix + ".arguspack"
	trust := "acme=" + prefix + ".pub"
	ok := func(args ...string) string {
		t.Helper()
		code, out, diag := invoke("", append([]string{"rules"}, args...)...)
		if code != 0 {
			t.Fatal(args, code, out, diag)
		}
		return out
	}
	ok("init", dir)
	ok("check", dir, "--logs", source, "--app", "reports.example.test")
	ok("list", "--profile", "hunt")
	ok("keygen", "--out", prefix)
	ok("sign", dir, "--namespace", "acme", "--version", "4", "--key", prefix+".key", "-o", pack)
	ok("verify", pack, "--trust", trust)
	ok("diff", dir, pack, "--trust", trust)
	hash, _ := fileDigest(t, pack)
	code, out, diag := invoke("", source, "--profile", "hunt", "--pack", pack, "--trust", trust, "--pin", "acme="+hash, "--json")
	if code != 2 || !strings.Contains(out, `"trust":"verified"`) || !strings.Contains(out, `"trust":"embedded"`) {
		t.Fatal(code, diag)
	}
	for _, args := range [][]string{
		{"rules", "init", dir}, {"rules", "init", dir + "2", "--guided"}, {"rules", "keygen", "--out", prefix},
		{"rules", "verify", pack}, {"rules", "verify", pack, "--trust", "other=" + prefix + ".pub"},
		{source, "--pack", pack, "--trust", trust, "--pin", "acme=" + strings.Repeat("0", 64)},
		{source, "--pack", pack, "--trust", trust, "--rules", dir}, {source, "--trust", trust}, {source, "--profile", "bad"},
	} {
		if code, _, _ := invoke("", args...); code != 1 {
			t.Errorf("accepted %v", args)
		}
	}
	alias := filepath.Join(root, "alias.jsonl")
	if err := os.Link(pack, alias); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := invoke("", source, "--pack", pack, "--trust", trust, "--matches", "-o", alias); code != 1 {
		t.Fatal("replaced pack alias")
	}
	if got, _ := fileDigest(t, pack); got != hash {
		t.Fatal("modified input")
	}
	if err := os.WriteFile(pack, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if code, _, diag := invoke("", "missing-log", "--pack", pack, "--trust", trust); code != 1 || strings.Contains(diag, "missing-log") {
		t.Fatal("opened logs before verification", diag)
	}
}

type closedPipe struct{}

func (closedPipe) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestMatchesFailClosed(t *testing.T) {
	if code := Run(context.Background(), []string{source, "--rules", team, "--matches"}, strings.NewReader(""), closedPipe{}, io.Discard); code != 1 {
		t.Fatal("broken pipe", code)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dir := t.TempDir()
	if code := Run(ctx, []string{source, "--rules", team, "--matches", "-o", filepath.Join(dir, "case")}, strings.NewReader(""), io.Discard, io.Discard); code != 130 {
		t.Fatal("cancellation", code)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal(files, err)
	}
	path := filepath.Join(dir, "case.jsonl")
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := save(context.Background(), path, func(w io.Writer) error { _, _ = w.Write([]byte("partial")); return errors.New("late failure") })
	if err == nil || ruleRead(t, path) != "original" {
		t.Fatal("overwrote report")
	}
}

func TestHuntArchiveAndScope(t *testing.T) {
	p := filepath.Join(t.TempDir(), "source.zip")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	z := zip.NewWriter(f)
	for _, basename := range []string{"edge.ndjson", "origin.ndjson"} {
		w, err := z.Create(basename)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, ruleRead(t, source+"/"+basename)); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(z.Close(), f.Close()); err != nil {
		t.Fatal(err)
	}
	// Core intentionally skips the join index for a single input, including a ZIP.
	for _, tc := range []struct {
		path   string
		sep    bool
		joined int
	}{{p, false, 0}, {source, false, 1}, {source, true, 0}} {
		args := []string{tc.path, "--rules", team, "--matches", "--since", "2026-06-03", "--until", "2026-06-03T09:16:00Z"}
		if tc.sep {
			args = append(args, "--separate-files")
		}
		code, out, diag := invoke("", args...)
		if code != 2 {
			t.Fatal(code, diag)
		}
		rows, s := parseMatches(t, out)
		if !strings.Contains(out, "edge.ndjson") || s.Counts.Excluded != 2 || len(rows)+s.Counts.Joined != 3 || s.Counts.Joined != tc.joined {
			t.Fatal(tc, s.Counts)
		}
	}
}

func TestPilotAndNativeOnly(t *testing.T) {
	code, out, diag := invoke("", "demo", "--profile", "hunt", "--matches")
	if code != 0 {
		t.Fatal(code, diag)
	}
	rows, s := parseMatches(t, out)
	if !s.Demo || len(rows) != 3 || len(s.Coverage) != 3 {
		t.Fatal(s.Counts)
	}
	for _, rule := range s.Coverage {
		if rule.Matches != 1 {
			t.Fatal(rule)
		}
	}
	code, out, diag = invoke(demoLog, "-", "--matches")
	if code != 2 {
		t.Fatal(code, diag)
	}
	rows, s = parseMatches(t, out)
	if len(rows) == 0 || s.Counts.NativeOnly != len(rows) || s.Counts.Leads != 0 {
		t.Fatal(s.Counts)
	}
	for _, e := range rows {
		if e.Review != "" {
			t.Error("native-only record has optional classification")
		}
	}
	if code, out, diag = invoke("", source, "--rules", team, "--app", "other.example.test", "--matches"); code != 4 {
		t.Fatal(code, diag)
	}
	rows, s = parseMatches(t, out)
	if len(rows) > 0 || s.Counts.Requests != 0 || s.Counts.Excluded != 5 || s.RulesPartial {
		t.Fatal(s.Counts)
	}
}

func TestRuleDiagnosticsAndEscaping(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "test.json")
	put := func(data string) {
		if err := os.WriteFile(f, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put(strings.Replace(ruleRead(t, team+"/export-large.json"), "origin.bytes", "origin.size", 1))
	code, out, diag := invoke("", "rules", "check", dir, "--json")
	if code != 1 || diag != "" || !strings.Contains(out, `"code":"unknown_field"`) || !strings.Contains(out, "origin.bytes") || !strings.Contains(out, `"column":`) {
		t.Fatal(code, out, diag)
	}
	put(strings.Replace(string(hunt.Starter), "All rows requested from report export", "=TEST <script>ignored</script>", 1))
	dest := filepath.Join(t.TempDir(), "private")
	if code, _, diag := invoke("", source, "--rules", dir, "-o", dest); code != 2 {
		t.Fatal(code, diag)
	}
	html := ruleRead(t, filepath.Join(dest, "report.html"))
	if strings.Contains(html, "<script>") || !strings.Contains(html, "&lt;script&gt;") {
		t.Fatal("unsafe HTML")
	}
	if !strings.Contains(ruleRead(t, filepath.Join(dest, "rules.csv")), "'=TEST") {
		t.Fatal("formula cell not escaped")
	}
	code, out, diag = invoke("", source, "--rules", dir, "--json", "--share")
	if code != 2 || strings.Contains(out+diag, "TEST") {
		t.Fatal("shared author text")
	}
}

func TestNativeProjectionUnchanged(t *testing.T) {
	for _, path := range []string{fixture, "../../tests/fixtures/iis.log", source} {
		var prev map[string]any
		for _, extra := range [][]string{nil, {"--profile", "hunt"}, {"--rules", team}} {
			_, out, diag := invoke("", append([]string{path, "--json"}, extra...)...)
			var doc map[string]any
			if err := json.Unmarshal([]byte(out), &doc); err != nil {
				t.Fatal(err, diag)
			}
			delete(doc, "hunt")
			delete(doc, "partial")
			delete(doc["provenance"].(map[string]any), "content")
			if prev != nil && !reflect.DeepEqual(doc, prev) {
				for k, v := range prev {
					if !reflect.DeepEqual(doc[k], v) {
						t.Error(path, k)
					}
				}
			}
			prev = doc
		}
	}
}

func TestGuidedDraftInterruptAtConfirmation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	in, send, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	defer send.Close()
	prompts, output := io.Pipe()
	defer prompts.Close()
	defer output.Close()
	done := make(chan error, 1)
	go func() {
		_, _, err := guidedDraft(ctx, in, output)
		output.Close()
		done <- err
	}()
	if _, err := io.WriteString(send, "team/one\nTitle\nAuthor\nTicket\nexample.test\nGET\n/reports\n\nRegular use\nCheck audit trail\n"); err != nil {
		t.Fatal(err)
	}
	var text strings.Builder
	buf := make([]byte, 1024)
	for !strings.Contains(text.String(), "Save this draft?") {
		n, err := prompts.Read(buf)
		if err != nil {
			t.Fatal(err, text.String())
		}
		text.Write(buf[:n])
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("confirmation continued waiting for input after interruption")
	}
}

func TestGuidedDraftRetriesInPlace(t *testing.T) {
	input := strings.Join([]string{"Bad ID", "web/reserved", "team/report", "Title", "", "Analysts", "OPS-1", "https://demo.test", "demo.test", "GET /", "get", "/report?one", "/report", "password", "", "Scheduled", "Check jobs", "yse", "yes"}, "\n")
	var out strings.Builder
	name, data, err := guidedDraft(context.Background(), strings.NewReader(input), &out)
	if err != nil || name != "report.json" || hunt.ValidateDraft(data) != nil || strings.Contains(out.String(), "Synthetic exact value") || strings.Contains(string(data), "password") {
		t.Fatal(err, out.String())
	}
}

func TestRuleErrorLocationsAndTrace(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "one.json")
	put := func(data string) {
		if err := os.WriteFile(p, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put(strings.Replace(string(hunt.Starter), `"title"`, `"titled"`, 1))
	code, out, diag := invoke("", "rules", "check", dir, "--json")
	var d hunt.Diagnostic
	if json.Unmarshal([]byte(out), &d) != nil || code != 1 || diag != "" || d.Code != "unknown_field" || d.Line != 5 || d.Column != 3 || d.File != "one.json" {
		t.Fatal(code, out, diag)
	}
	put(strings.Replace(string(hunt.Starter), "all=%31", "all=privatevalue", 1))
	code, out, diag = invoke("", "rules", "explain", dir, "acme/export-all", "--example", "2")
	if code != 1 || out != "" || !strings.Contains(diag, "parameter equals") || !strings.Contains(diag, "expected match, got miss") || strings.Contains(diag, "privatevalue") {
		t.Fatal(code, out, diag)
	}
	code, out, diag = invoke("", "rules", "check", dir, "--json")
	if json.Unmarshal([]byte(out), &d) != nil || code != 1 || diag != "" || d.Example != 2 || d.Code != "example_failed" || len(d.Steps) == 0 || strings.Contains(out, "privatevalue") {
		t.Fatal(code, out, diag)
	}
	if code, out, _ := invoke("", source, "--rules", dir, "--matches"); code != 1 || out != "" {
		t.Fatal("invalid rule entered scan")
	}
}

func TestGuidedDraft(t *testing.T) {
	lines := []string{"team/one", "Title", "Author", "Ticket", "example.test", "GET", "/reports", "all", "1", "Regular use", "Check the audit trail", "y"}
	name, b, err := guidedDraft(context.Background(), strings.NewReader(strings.Join(lines, "\n")), io.Discard)
	if err != nil || name != "one.json" || hunt.ValidateDraft(b) != nil {
		t.Fatal(err)
	}
	for _, pair := range []struct {
		i     int
		value string
	}{{7, "password"}, {6, "/reports?q=x"}, {11, "no"}} {
		input := slices.Clone(lines)
		input[pair.i] = pair.value
		if _, _, err := guidedDraft(context.Background(), strings.NewReader(strings.Join(input, "\n")), io.Discard); err == nil {
			t.Error("accepted", pair)
		}
	}
}
