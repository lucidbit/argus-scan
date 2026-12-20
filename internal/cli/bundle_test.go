package cli

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lucidbit/argus-scan/internal/scan"
)

func TestReportBundle(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "synthetic-private.log")
	data := strings.ReplaceAll(originLine, "view=one", "password=x9&view=<em>private</em>")
	data = strings.Replace(data, "req-001", "=private", 1)
	data = strings.Replace(data, `"APP.TEST"`, `"=private.test"`, 1)
	if err := os.WriteFile(file, []byte(data+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "review")
	code, out, diag := invoke("", file, "-o", dir+string(os.PathSeparator), "--json")
	if code != 2 || !strings.Contains(diag, "report written") {
		t.Fatal(code, diag)
	}
	load := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || len(b) == 0 || bytes.Contains(b, []byte("password=x9")) {
			t.Fatalf("unsafe or missing %s (%v)", name, err)
		}
		return b
	}
	var doc struct {
		Schema   string
		Findings []struct {
			ID, Association string
			Priority        struct{ Level, Reason string }
			Evidence        []struct{ Signal string }
		}
	}
	if string(load("report.json")) != out || json.Unmarshal([]byte(out), &doc) != nil || doc.Schema != "argus.report/v1-beta.1" || len(doc.Findings) != 1 {
		t.Fatal("inconsistent JSON")
	}
	item := doc.Findings[0]
	if item.ID != "F-0001" || item.Association != "unattributed" || item.Priority.Level != "medium" || len(item.Evidence) < 1 {
		t.Fatal(item)
	}
	page := string(load("report.html"))
	for _, part := range []string{item.Priority.Reason, item.ID, item.Evidence[0].Signal, "&lt;em&gt;private&lt;/em&gt;", "default-src 'none'"} {
		if !strings.Contains(page, part) {
			t.Errorf("missing %q", part)
		}
	}
	for _, part := range []string{"<em>private", "<script", " src=", " href=", "url(", "@import"} {
		if strings.Contains(page, part) {
			t.Errorf("active HTML %q", part)
		}
	}
	for _, table := range []string{"findings", "evidence", "endpoints", "lookups"} {
		rows, err := csv.NewReader(bytes.NewReader(load(table + ".csv"))).ReadAll()
		if err != nil || len(rows) < 2 || rows[1][0] != item.ID {
			t.Fatal(table, err)
		}
		for _, row := range rows[1:] {
			for _, v := range row {
				if strings.HasPrefix(strings.TrimSpace(v), "=") {
					t.Error("spreadsheet expression in", table)
				}
			}
		}
	}
	if code, _, _ := invoke("", file, "-o", dir); code != 1 || string(load("report.json")) != out {
		t.Fatal("existing bundle changed")
	}
}

func TestSharedBundleAndCancellation(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "private-output")
	input := filepath.Join(root, "private-host.log")
	data := strings.ReplaceAll(demoLog, "audit-", "private-")
	if err := os.WriteFile(input, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, diag := invoke("", input, "--share", "--experimental", "ai-assessment", "--json", "-o", dir)
	if code != 2 || !json.Valid([]byte(out)) || diag != "" {
		t.Fatal(code, diag)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 3 {
		t.Fatal(err, len(files))
	}
	for _, file := range files {
		b, err := os.ReadFile(filepath.Join(dir, file.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range []string{"private-", input, "192.0.2.", "i45219", ".git", "2026-", "sha256"} {
			if strings.Contains(string(b)+out+diag, value) {
				t.Error("share data leaked", file.Name())
			}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := bundle(ctx, filepath.Join(root, "aborted"), &scan.Result{}, false); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	if contents, err := os.ReadDir(root); err != nil || len(contents) != 2 {
		t.Fatal("staging files remain")
	}
}

func TestExitsAndPriority(t *testing.T) {
	if code, out, err := invoke("", "selftest"); code != 0 || err != "" || !strings.Contains(out, "Self-test passed") {
		t.Fatal(code, err)
	}
	for _, tc := range []struct {
		input  string
		code   int
		reason string
	}{
		{strings.Split(demoLog, "\n")[0], 0, ""},
		{"bad", 4, ""},
		{strings.Replace(originLine, `,"user_agent":"Example"`, "", 1), 2, "No qualifying origin response"},
		{edgeLine, 2, "No qualifying origin response"},
		{strings.Replace(originLine, "403", "302", 1), 2, "non-default 2xx or 3xx origin response"},
		{strings.Replace(originLine, "403", "200", 1), 2, "non-default 2xx or 3xx origin response"},
		{fmt.Sprintf(loginLine, 2), 0, ""},
	} {
		for _, args := range [][]string{{"-", "--json"}, {"--experimental=ai-assessment", "-", "--json"}} {
			code, out, err := invoke(tc.input, args...)
			if code != tc.code || err != "" || !json.Valid([]byte(out)) || !strings.Contains(out, tc.reason) {
				t.Fatalf("exit %d want %d reason %q, %s", code, tc.code, tc.reason, err)
			}
		}
	}
	if code, _, _ := invoke("", "--bad-option"); code != 1 {
		t.Error(code)
	}
}
