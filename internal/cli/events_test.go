package cli

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lucidbit/argus-scan/internal/triage"
)

func configFile(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "options.json")
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestEventsBeyondBothReportLimits(t *testing.T) {
	input := retentionInput(501, 101)
	args := []string{"-", "--keyword", "newsletter", "--strict", "--top", "1"}
	code, out, diag := invoke(input, append(args, "--events")...)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if code != 2 || diag != "" || len(lines) != 603 {
		t.Fatal(code, diag, len(lines))
	}
	seen := map[string]bool{}
	for i, line := range lines[:602] {
		var e struct {
			Type, Tool, Version, IP, Application, Priority, Severity, Rule, First string
			Time                                                                  string `json:"@timestamp"`
			Checks                                                                []triage.Check
			Evidence                                                              []triage.Record
		}
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		if e.Tool != "argus" || e.Version == "" || e.Time == "" || e.Time != e.First || e.Severity == "" || e.Priority == "" {
			t.Fatalf("missing event metadata on line %d", i+1)
		}
		key := e.IP
		if i < 501 {
			if e.Type != "incident" || e.Rule != "KEYWORD" || len(e.Checks) != 1 || e.Checks[0].Evidence.Line == 0 {
				t.Fatalf("invalid visit %d", i)
			}
		} else {
			key = e.Application
			if e.Type != "rotation" || e.Rule != "DISTRIBUTED-ENUM" || len(e.Evidence) != 3 {
				t.Fatalf("invalid group %d", i)
			}
		}
		if key == "" || seen[key] {
			t.Fatalf("missing or duplicate event %q", key)
		}
		seen[key] = true
	}
	var summary struct {
		Type            string
		Total           int `json:"priority_visits"`
		Groups          int `json:"rotation_groups"`
		Omitted         int
		RotationOmitted int `json:"rotation_omitted"`
		Read            struct{ Partial bool }
	}
	if json.Unmarshal([]byte(lines[602]), &summary) != nil || summary.Type != "summary" || summary.Total != 501 || summary.Groups != 101 || summary.Omitted+summary.RotationOmitted != 0 || summary.Read.Partial {
		t.Fatalf("incorrect completion summary %+v", summary)
	}
	// A larger ranked report also works without changing the stream contract.
	cfg := configFile(t, `{"max_visits":501,"max_groups":101}`)
	code, out, diag = invoke(input, append(args, "--config", cfg, "--json")...)
	var doc struct{ Triage triage.Report }
	if code != 2 || diag != "" || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Triage.Incidents) != 501 || len(doc.Triage.Rotations) != 101 {
		t.Fatal("configured retention", code, diag)
	}
}

func TestEventOutputAndIncompleteCoverage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	cfg := configFile(t, `{"max_visits":1,"max_groups":1}`)
	args := []string{"-", "--events", "--config", cfg, "--strict"}
	for _, tc := range []struct {
		input string
		code  int
		count int
	}{
		{demoLog, 2, 4},
		{demoLog + "malformed\n", 3, 4},
		{strings.Split(demoLog, "\n")[0], 0, 1},
		{"bad\n", 3, 1},
	} {
		code, out, diag := invoke(tc.input, args...)
		if code != tc.code || diag != "" || strings.Count(out, "\n") != tc.count || !strings.Contains(out, `"type":"summary"`) || strings.Contains(out, `"partial":true`) != (code == 3) {
			t.Fatal(code, diag)
		}
		code, stdout, diag := invoke(tc.input, append(args, "-o", path)...)
		file, err := os.ReadFile(path)
		if err != nil || code != tc.code || stdout != "" || string(file) != out {
			t.Fatal("file and stdout differ", code, diag, err)
		}
	}
	for _, extra := range [][]string{{"--json"}, {"--share"}, {"--experimental", "ai-assessment"}, {"-o", "review.txt"}, {"-o", "review"}, {"-o", "report.json"}} {
		if code, out, _ := invoke(demoLog, append(args, extra...)...); code != 1 || out != "" {
			t.Error("conflicting event output", extra)
		}
	}
}

func TestInterruptedEventsPreservePriorExport(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	if err := os.WriteFile(path, []byte("previous"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code := Run(ctx, []string{"-", "--events", "-o", path}, strings.NewReader(demoLog), io.Discard, io.Discard); code != 130 {
		t.Fatal(code)
	}
	if code, _, _ := invoke("", path, "--events", "-o", path); code != 1 {
		t.Fatal("input alias accepted")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "previous" {
		t.Fatal("prior export replaced", err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Fatal("unfinished output left behind", err)
	}
}
