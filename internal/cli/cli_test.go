package cli

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lucidbit/argus-scan/internal/detect"
)

const fixture = "../../tests/fixtures/access.log"

func invoke(input string, args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), args, strings.NewReader(input), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestHelpAndErrors(t *testing.T) {
	for _, tc := range []struct {
		args string
		code int
		part string
	}{
		{"", 1, "Usage:"}, {"--version", 0, "argus 0.10.0"}, {"--help", 0, "severity"},
		{"-h", 0, "--details"}, {"--details", 1, "path"}, {"--bad", 1, "unknown option"},
		{"missing-file.log", 1, "missing-file.log"}, {"-o", 1, "report path"},
		{"--output=", 1, "empty output"}, {"other", 1, "other"},
	} {
		t.Run(tc.args, func(t *testing.T) {
			code, out, err := invoke("", strings.Fields(tc.args)...)
			if code != tc.code || !strings.Contains(out+err, tc.part) {
				t.Errorf("code %d %q %q", code, out, err)
			}
		})
	}
}

func TestTextModes(t *testing.T) {
	t.Setenv("LC_ALL", "en_US.UTF-8")
	code, out, err := invoke("", "--experimental=ai-assessment", fixture)
	if code != 2 || err != "" || !strings.HasPrefix(out, "    ████") || strings.ContainsAny(out, "\x1b\u00a0") {
		t.Fatalf("code %d stderr %q", code, err)
	}
	flat := strings.Join(strings.Fields(out), " ")
	for _, part := range []string{
		"investigates web access logs offline", "1,013 requests from 26 IP addresses",
		"10 visits consistent with agent activity, 2026-11-20 10:00-15:32 UTC", "ARTEX in 4 of the 10 visits (self-identified in 1, inferred in 3)",
		"possible exposure in 3 of the 10 visits", "1 203.0.113.90 high unknown 15:30-15:32 5 leads",
		"10 10.20.0.7 medium unknown 13:10-13:14 none", "api_key=EXAM..., 2 of 2 with a 2xx response",
		"676 requests from 15 IP addresses", "203.0.113.31 named itself ARTEX with no matching requests",
	} {
		if !strings.Contains(flat, part) {
			t.Errorf("missing %q", part)
		}
	}
	for _, part := range []string{"Artex-Sync", "Why Argus", "account pages"} {
		if strings.Contains(out, part) {
			t.Errorf("unexpected %s", part)
		}
	}
	code, out, err = invoke("", "--experimental=ai-assessment", "--plain", fixture, "--details")
	if code != 2 || err != "" || !strings.HasPrefix(out, "Argus 0.10.0\n  Logs") || strings.Contains(out, "█") {
		t.Fatalf("code %d stderr %q", code, err)
	}
	flat = strings.Join(strings.Fields(out), " ")
	for _, part := range []string{"[1] 203.0.113.90", "Why Argus names ARTEX", "Example matching requests", "10.20.0.3 sent what looks like ARTEX", "198.51.100.70 sent what looks like ARTEX", "198.51.100.55", "access.log:", "3 different matching requests to /search", "account pages it used: log in 2 times, password reset once"} {
		if !strings.Contains(flat, part) {
			t.Errorf("missing %q", part)
		}
	}
	if strings.Count(out, "Evidence for the agent assessment") != 10 {
		t.Fatal("expected one block per assessment")
	}
}

func TestJSONReport(t *testing.T) {
	code, out, err := invoke("", "--experimental=ai-assessment", "--details", fixture, "--json")
	if code != 2 || err != "" {
		t.Fatalf("code %d stderr %q", code, err)
	}
	var doc struct {
		Tool, Version string
		Read          struct{ Requests, Addresses, Visits int }
		Flagged       []map[string]any
		Rest          struct {
			Requests int
			Hinted   []map[string]any
		} `json:"not_flagged"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Tool != "argus" || doc.Version != "0.10.0" || doc.Read.Requests != 1013 || doc.Read.Addresses != 26 || doc.Read.Visits != 26 || len(doc.Flagged) != 11 || len(doc.Rest.Hinted) != 1 {
		t.Fatal("bad report counts")
	}
	sum := doc.Rest.Requests
	for _, row := range doc.Flagged {
		sum += int(row["requests"].(float64))
		for _, field := range []string{"ip", "address", "linked_addresses", "verdict", "framework_evidence", "first", "last", "clients", "client_count", "automated_share", "attack_requests", "attack_kinds", "attack_variations", "timing", "posing_browsers", "reasons", "attack_examples", "hints"} {
			if row[field] == nil {
				t.Errorf("unexpected null %s", field)
			}
		}
		switch row["ip"] {
		case "203.0.113.31":
			if row["exposed"] != nil || row["confidence"] != nil || row["verdict"] != "artex-label" {
				t.Error(row)
			}
		case "203.0.113.10":
			if row["framework"] != nil || row["confidence"] != "high" {
				t.Error("unexpected association")
			}
		case "203.0.113.90":
			x := row["exposed"].(map[string]any)
			if len(x["secrets"].([]any)) != 5 || len(x["leaks"].([]any)) != 4 || x["signed_in"].(map[string]any)["svc-backup"] != float64(10) {
				t.Error("exposure count")
			}
			if x["secrets_in_urls"].([]any)[0].(map[string]any)["masked"] != "EXAM... (21 characters)" {
				t.Error("token mask")
			}
		}
	}
	if sum != doc.Read.Requests || doc.Rest.Hinted[0]["verdict"] != nil {
		t.Error("bad accounting")
	}
}

type checkHeader struct {
	t   *testing.T
	out *bytes.Buffer
}

func (c checkHeader) Read([]byte) (int, error) {
	if s := c.out.String(); !strings.Contains(s, "Logs       standard input") || strings.Contains(s, "Scanned") {
		c.t.Errorf("header before reading %q", s)
	}
	return 0, io.EOF
}

func TestStreamingHeaderAndNoRecords(t *testing.T) {
	var out, err bytes.Buffer
	if code := Run(context.Background(), []string{"--plain", "-"}, checkHeader{t, &out}, &out, &err); code != 4 || err.Len() != 0 || !strings.Contains(out.String(), "no supported records") {
		t.Errorf("%d %q %q", code, out.String(), err.String())
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code := Run(ctx, []string{"--json", "-"}, nil, io.Discard, &err); code != 130 || !strings.Contains(err.String(), "stopped") {
		t.Error(code, err.String())
	}
}

func TestOutputProtection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "input.txt")
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{path, dir} {
		code, _, err := invoke("", target, "-o", path)
		if code != 1 || !strings.Contains(err, "one of the logs to scan") {
			t.Errorf("%d %s", code, err)
		}
	}
	for name, link := range map[string]func(string, string) error{"hardlink": os.Link, "symlink": os.Symlink} {
		t.Run(name, func(t *testing.T) {
			alias := filepath.Join(dir, name+".txt")
			if err := link(path, alias); err != nil {
				if runtime.GOOS == "windows" && name == "symlink" {
					t.Skipf("symbolic links unavailable on this host: %v", err)
				}
				t.Fatal(err)
			}
			// Some Windows compatibility layers acknowledge the request
			// without creating the link. Check the fixture before running Argus.
			_, err := os.Lstat(alias)
			if runtime.GOOS == "windows" && name == "symlink" && errors.Is(err, os.ErrNotExist) {
				t.Skip("host accepted symlink creation but did not create the file")
			}
			if err != nil {
				t.Fatal(err)
			}
			code, _, diagnostic := invoke("", path, "--output="+alias)
			if code != 1 || !strings.Contains(diagnostic, "one of the logs to scan") {
				t.Errorf("code %d, diagnostic %q", code, diagnostic)
			}
		})
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "original" {
		t.Fatal("changed input")
	}
	output := filepath.Join(dir, "out.json")
	code, out, err := invoke("", fixture, "--json", "-o", output)
	if code != 2 || out != "" || !strings.Contains(err, "report written") {
		t.Fatal(code, err)
	}
	before, readErr := os.ReadFile(output)
	if readErr != nil || !json.Valid(before) {
		t.Fatal("invalid report")
	}
	_, writeErr := save(context.Background(), output, func(w io.Writer) error { return errors.New("failed") })
	after, readErr := os.ReadFile(output)
	if writeErr == nil || readErr != nil || !bytes.Equal(before, after) {
		t.Error("failed write replaced report")
	}
	if code, _, _ := invoke("", fixture, "-o", filepath.Join(dir, "absent", "report")); code != 1 {
		t.Error(code)
	}
}

func TestSafeReportsAndDiagnostics(t *testing.T) {
	dir := t.TempDir()
	key := "ghp_" + strings.Repeat("a1B2c3D4e5", 3)
	path := filepath.Join(dir, key+".log")
	data := strings.Repeat("\x1b[31m203.0.113.9 - - [20/Nov/2026:12:00:00 +0000] \"GET /.env?api_key=abcdefgh12345678 HTTP/1.1\" 200 812 \"-\" \"norma/0.4 "+key+"\u202e\"\n", 3)
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	unsafe := regexp.MustCompile(`[\x00-\x09\x0b-\x1f\x7f-\x{9f}\x{200b}-\x{200f}\x{2028}-\x{202e}]`)
	for _, flag := range []string{"--json", "--details", "--plain"} {
		code, out, err := invoke("", dir, flag)
		if code != 2 || !strings.Contains(out, "203.0.113.9") || unsafe.MatchString(out+err) || strings.Contains(out+err, key) || strings.Contains(out+err, "abcdefgh12345678") {
			t.Errorf("unsafe or missing output %s code %d", flag, code)
		}
	}
	_, _, err := invoke("", path+".missing")
	if strings.Contains(err, key) {
		t.Fatal("raw key in diagnostics")
	}
}

func TestProgress(t *testing.T) {
	var out bytes.Buffer
	s := status{stream: &out, columns: 50}
	s.show("Reading", "access.log: 10%, 4,096 lines so far")
	s.show("Reading", "too soon")
	s.show("Checking", "1 of 9 visits")
	s.last = time.Time{}
	s.show("Checking", "a long line that does not fit the terminal")
	s.done()
	lines := strings.Split(out.String(), "\r")
	if len(lines) != 6 || len(lines[1]) != len(lines[2]) || len(lines[3]) != 49 || !strings.HasSuffix(lines[3], "...") || lines[4] != strings.Repeat(" ", 49) {
		t.Errorf("%q", lines)
	}
}

func BenchmarkGzipToJSON(b *testing.B) {
	input, err := os.ReadFile(fixture)
	if err != nil {
		b.Fatal(err)
	}
	var data bytes.Buffer
	w := gzip.NewWriter(&data)
	if _, err = w.Write(input); err != nil {
		b.Fatal(err)
	}
	if err = w.Close(); err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(input)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if code := Run(context.Background(), []string{"-", "--json"}, bytes.NewReader(data.Bytes()), io.Discard, io.Discard); code != 2 {
			b.Fatal(code)
		}
	}
}

func TestLabelTextPreservesOrderAndAttackCounts(t *testing.T) {
	row := func(ip, hour, path string) string {
		return fmt.Sprintf("%s - - [20/Nov/2026:%s:00:00 +0000] \"GET %s HTTP/1.1\" 404 25 \"-\" \"ARTEX-Assessment/1.0\"\n", ip, hour, path)
	}
	// The first address appears out of chronological order, and has
	// separate visits. Neither IP order nor the JSON ranking is correct
	// for these notes in the text report.
	input := row("192.0.2.9", "14", "/") +
		row("192.0.2.1", "11", "/.env") + row("192.0.2.1", "11", "/.git/config") +
		row("192.0.2.9", "10", "/.env") + row("192.0.2.8", "12", "/")
	for _, detail := range []bool{false, true} {
		args := []string{"--experimental=ai-assessment", "--plain", "-"}
		if detail {
			args = append(args, "--details")
		}
		code, out, stderr := invoke(input, args...)
		if code != 2 || stderr != "" {
			t.Fatal(code, stderr)
		}
		flat := strings.Join(strings.Fields(out), " ")
		want := []string{
			"192.0.2.9 named itself ARTEX and sent 1 matching request", "10:00 UTC",
			"192.0.2.9 named itself ARTEX with no matching requests", "14:00 UTC",
			"192.0.2.1 named itself ARTEX and sent 2 matching requests", "11:00 UTC",
			"192.0.2.8 named itself ARTEX with no matching requests",
		}
		for _, part := range want {
			_, rest, ok := strings.Cut(flat, part)
			if !ok {
				t.Fatalf("expected %q in order in %q", part, flat)
			}
			flat = rest
		}
	}
	code, out, _ := invoke(input, "--experimental=ai-assessment", "--json", "-")
	var report struct {
		Flagged []struct {
			Verdict, IP string
			Count       int `json:"attack_requests"`
		}
	}
	if code != 2 || json.Unmarshal([]byte(out), &report) != nil || len(report.Flagged) != 4 {
		t.Fatal("invalid label JSON")
	}
	if first := report.Flagged[0]; first.Verdict != "artex-label" || first.IP != "192.0.2.1" || first.Count != 2 {
		t.Errorf("unexpected JSON ranking %+v", first)
	}
}

func TestRedirectedInputCannotBeOutput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input.json")
	const input = "ordinary sample\n"
	if err := os.WriteFile(path, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{"-", "--json", "--output", path}, f, &stdout, &stderr)
	if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "one of the logs") {
		t.Fatalf("code %d stdout %q stderr %q", code, stdout.String(), stderr.String())
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != input {
		t.Fatal("redirected input changed")
	}
}

func TestReportCanceledBeforeReplacement(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "old-report")
	const original = "previous"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, err := save(ctx, path, func(w io.Writer) error {
		_, err := io.WriteString(w, "new")
		cancel()
		return err
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != original {
		t.Fatal("previous report was replaced")
	}
	items, err := os.ReadDir(dir)
	if err != nil || len(items) != 1 {
		t.Fatal("report temp file was not removed")
	}
}

func TestFlagAndInputOrdering(t *testing.T) {
	for _, tc := range []struct {
		args   []string
		paths  []string
		output string
	}{
		{[]string{"a", "--plain", "b", "--output=out", "--json", "-"}, []string{"a", "b", "-"}, "out"},
		{[]string{"-oout", "--", "--details", "-file"}, []string{"--details", "-file"}, "out"},
		{[]string{"--output=-out", "-"}, []string{"-"}, "-out"},
	} {
		got, err := parse(tc.args)
		if err != nil || !slices.Equal(got.paths, tc.paths) || got.output != tc.output || got.details {
			t.Errorf("%v got %+v %v", tc.args, got, err)
		}
	}
}

func TestFractionalTimesInJSON(t *testing.T) {
	const input = "192.0.2.7 - - [20/Nov/2026:12:00:00.123456 +0200] \"GET / HTTP/1.1\" 200 5 \"-\" \"ARTEX-Assessment/1.0\"\n"
	code, output, diagnostic := invoke(input, "--experimental=ai-assessment", "--json", "-")
	const want = "2026-11-20T10:00:00.123456Z"
	if code != 2 || diagnostic != "" {
		t.Fatalf("code %d stderr %q", code, diagnostic)
	}
	var doc struct {
		Flagged []struct {
			First, Last string
			Evidence    []detect.Evidence `json:"framework_evidence"`
		}
	}
	if err := json.Unmarshal([]byte(output), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Flagged) != 1 || len(doc.Flagged[0].Evidence) != 1 || len(doc.Flagged[0].Evidence[0].Examples) != 1 {
		t.Fatal("missing label evidence")
	}
	v := doc.Flagged[0]
	if v.First != want || v.Last != want || v.Evidence[0].Examples[0].Time.Format(time.RFC3339Nano) != want {
		t.Errorf("inconsistent event time %+v", v)
	}
}
