package cli

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lucidbit/argus-scan/internal/triage"
)

func TestCloudFrontStatusThroughCLI(t *testing.T) {
	input := "#Version: 1.0\n#Fields: date time c-ip cs-method cs-uri-stem sc-status x-edge-result-type x-edge-request-id x-host-header cs(User-Agent) time-taken\n" +
		"2026-12-04 08:12:15 192.0.2.55 GET /backup.sql 200 Hit sample-001 site.example Fixture 0.120\n"
	code, out, diag := invoke(input, "-", "--format", "cloudfront", "--json")
	var doc struct {
		Read struct {
			Origin  int `json:"origin_status_known"`
			Formats map[string]int
			Partial bool
		}
		Triage triage.Report
	}
	if code != 2 || diag != "" || json.Unmarshal([]byte(out), &doc) != nil || doc.Read.Formats["cloudfront"] != 1 || doc.Read.Partial || doc.Read.Origin != 0 || len(doc.Triage.Incidents) != 1 {
		t.Fatal(code, diag, doc.Read)
	}
	item := doc.Triage.Incidents[0]
	e := item.Checks[0].Evidence
	if item.PhaseEvidence != nil || item.OriginResponses != 0 || item.Priority != "medium" || e.Point != "cloudfront" || e.EdgeStatus == nil || *e.EdgeStatus != 200 || e.OriginStatus != 0 || e.Line != 3 || e.Duration != 120 || e.RequestID != "sample-001" {
		t.Fatal(item)
	}
	code, out, diag = invoke(input, "formats", "detect", "-")
	if code != 0 || diag != "" || !strings.Contains(out, "cloudfront:1") || strings.Contains(out, "origin_status:1") {
		t.Fatal(code, diag, out)
	}
	code, out, diag = invoke(input, "-", "--format", "iis-w3c", "--strict", "--json")
	if code != 3 || strings.Contains(out, `"origin_status":200`) {
		t.Fatal(code, diag)
	}
}

func TestPipeSessionAndScope(t *testing.T) {
	line := "2026-12-10T18:33:55Z|192.0.2.44|GET|/item|200|2048|Demo|pass|private-session-token\n"
	code, out, diag := invoke(line, "-", "--format", "pipe", "--json", "--keyword", "item")
	if code != 2 || diag != "" || !strings.Contains(out, `"edge_action":"allow"`) || strings.Contains(out+diag, "private-session-token") || strings.Contains(out, `"origin_status":200`) {
		t.Fatal(code, diag)
	}
	code, _, _ = invoke(line, "-", "--strict", "--json")
	if code != 3 {
		t.Fatal("ambiguous layout passed automatic detection")
	}
}

func TestIndicatorImportThroughCLI(t *testing.T) {
	file := filepath.Join(t.TempDir(), "indicators.csv")
	const dataset = "indicator,kind,valid_from,valid_until,context\n192.0.2.33,ip,2026-12-01,2026-12-01,never-print-this\n"
	if err := os.WriteFile(file, []byte(dataset), 0600); err != nil {
		t.Fatal(err)
	}
	line := "192.0.2.33 - - [01/Dec/2026:00:00:00 +0000] \"GET / HTTP/1.1\" 200 9 \"-\" \"Reader\"\n"
	code, out, diag := invoke(line, "-", "--json", "--ioc-file", file)
	if code != 2 || diag != "" || !strings.Contains(out, `"id":"IOC"`) || !strings.Contains(out, fmt.Sprintf("%x", sha256.Sum256([]byte(dataset)))) || strings.Contains(out, "never-print-this") {
		t.Fatal("local indicator match or provenance", code, diag)
	}
	code, out, diag = invoke(line, "-", "--json", "--allow", file)
	if code != 1 || out != "" || strings.Contains(diag, "never-print-this") {
		t.Fatal("unexpected allowance", code)
	}
	code, out, diag = invoke(strings.Replace(line, "01/Dec", "02/Dec", 1), "-", "--json", "--ioc-file", file)
	if code != 0 || diag != "" || strings.Contains(out, `"id":"IOC"`) {
		t.Fatal("expired address matched")
	}
}

func TestNewIndicatorNearMiss(t *testing.T) {
	for _, tc := range []struct{ path, agent, want string }{
		{"/reports/db_backup.sql.gz", "Reader", "REQUEST-SENSITIVE-FILE"},
		{"/reports/db_backup.sql.gz.html", "Reader", ""},
		{"/reports/backup.sql-guide", "Reader", ""},
		{"/main", "Nuclei", "SCANNER-LABEL"},
		{"/main", "ExampleTool", ""},
	} {
		line := fmt.Sprintf("192.0.2.33 - - [01/Dec/2026:00:00:00 +0000] \"GET %s HTTP/1.1\" 200 9 \"-\" \"%s\"\n", tc.path, tc.agent)
		code, out, diag := invoke(line, "-", "--json")
		var result struct{ Triage triage.Report }
		expected := 0
		if tc.want != "" {
			expected = 2
		}
		if code != expected || diag != "" || json.Unmarshal([]byte(out), &result) != nil {
			t.Fatal(code, diag)
		}
		if tc.want == "" {
			if result.Triage.Total != 0 {
				t.Error("near miss flagged", tc.path)
			}
			continue
		}
		if result.Triage.Total != 1 || result.Triage.Incidents[0].Checks[0].ID != tc.want {
			t.Fatal("missing indicator", tc.path)
		}
		if tc.want == "SCANNER-LABEL" && result.Triage.Incidents[0].Priority != "low" {
			t.Fatal("tool label over-ranked")
		}
	}
}
