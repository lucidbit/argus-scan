package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDemoAndTypedLines(t *testing.T) {
	code, text, err := invoke("", "demo", "--plain", "--top=1")
	if code != 0 || err != "" || !strings.Contains(text, "2 addresses") || !strings.Contains(text, "1 of 2 visits") {
		t.Fatal(code, text, err)
	}
	code, lines, err := invoke("", "demo", "--jsonl")
	if code != 0 || err != "" {
		t.Fatal(code, err)
	}
	counts := map[string]int{}
	for _, s := range strings.Split(strings.TrimSpace(lines), "\n") {
		var item struct {
			Type, Version string
			Data          json.RawMessage
		}
		if err := json.Unmarshal([]byte(s), &item); err != nil || item.Version != "0.10.0" || len(item.Data) == 0 {
			t.Error("invalid typed record")
		}
		counts[item.Type]++
	}
	if counts["summary"] != 1 || counts["incident"] != 2 || counts["rotation"] != 1 {
		t.Error(counts)
	}
	for _, args := range [][]string{{"-", "--json", "--jsonl"}, {"--top", "0", "-"}, {"-", "-"}, {"demo", "unexpected"}, {"--top=501", "-"}, {"--keyword", "--json"}} {
		if code, _, _ := invoke("", args...); code != 1 {
			t.Error(args)
		}
	}
}

func TestShareContainsOnlyAggregates(t *testing.T) {
	temp := t.TempDir()
	private := "private-name-406"
	input := filepath.Join(temp, private+".log")
	data := strings.ReplaceAll(demoLog, "TestClient", private) + private + "\n"
	if err := os.WriteFile(input, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"--details", "--json", "--jsonl", "--plain"} {
		for _, file := range []bool{true, false} {
			args := []string{input, "--share", mode, "--strict", "--keyword", private}
			target := filepath.Join(temp, private+"-output.txt")
			if file {
				args = append(args, "-o", target)
			}
			code, out, diag := invoke("", args...)
			if file {
				if out != "" {
					t.Fatal("unexpected stdout")
				}
				b, err := os.ReadFile(target)
				if err != nil {
					t.Fatal(err)
				}
				out = string(b)
			}
			if code != 3 || diag != "" || out == "" {
				t.Fatalf("unexpected share result %d %s", code, diag)
			}
			for _, secret := range []string{private, ".git", "i45219", "192.0.2.", "2026-", "sha256", temp, "evidence"} {
				if strings.Contains(out+diag, secret) {
					t.Error("identifiers in share mode", mode)
				}
			}
			if strings.HasPrefix(mode, "--json") && !json.Valid([]byte(out)) {
				t.Error("invalid aggregate JSON")
			}
		}
	}
	if code, out, err := invoke("", input+".missing", "--share"); code != 1 || strings.Contains(out+err, private) {
		t.Fatal("unsafe diagnostic")
	}
}

func TestLocalIndicatorsAndIndependentReview(t *testing.T) {
	temp := t.TempDir()
	path := filepath.Join(temp, "watch.txt")
	list := "192.0.2.10 2026-12-01 2026-12-31\n"
	if err := os.WriteFile(path, []byte(list), 0600); err != nil {
		t.Fatal(err)
	}
	input := strings.Split(demoLog, "\n")[0] + "\n"
	code, out, err := invoke(input, "-", "--json", "--keyword", "BROWSER", "--ioc-file="+path)
	if code != 2 || err != "" || !strings.Contains(out, "KEYWORD") || !strings.Contains(out, `"IOC"`) {
		t.Fatal(code, err)
	}
	if code, _, _ := invoke(input, "-", "--ioc-file", path, "-o", path); code != 1 {
		t.Fatal("watch list alias")
	}
	if b, _ := os.ReadFile(path); string(b) != list {
		t.Fatal("changed watch file")
	}
	code, text, err := invoke(demoLog, "-", "--details", "--plain")
	for _, expect := range []string{"REQUEST-SENSITIVE-FILE", "<stdin>:5", "SHARED-INTENT", "<stdin>:2", "<stdin>:4", "Next"} {
		if code != 2 || err != "" || !strings.Contains(text, expect) {
			t.Errorf("missing %s", expect)
		}
	}
}

func TestLoginFieldCannotEstablishPasswordExposure(t *testing.T) {
	input := strings.Repeat(`192.0.2.3 - analyst [20/Nov/2026:10:00:05 +0000] "GET /.env HTTP/1.1" 403 29 "-" "norma/0.4"`+"\n", 3)
	for _, format := range []string{"--plain", "--details", "--json", "--jsonl"} {
		code, text, err := invoke(input, "-", format)
		if code != 2 || err != "" || !strings.Contains(text, "192.0.2.3") || strings.Contains(text, "account password") || strings.Contains(text, "signed in as") {
			t.Fatal("unfounded account claim", format)
		}
	}
}
