package cli

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestConfigValidationAndProvenance(t *testing.T) {
	if code, out, _ := invoke(demoLog, "-", "--config", configFile(t, "{}"), "--json"); code != 2 || !strings.Contains(out, `"omitted":0`) {
		t.Fatal("empty settings must keep defaults")
	}
	for _, bad := range []string{
		"", "null", "[]", "{} {}",
		`{"max_visits":-1}`, `{"max_visits":10001}`, `{"max_groups":0}`, `{"max_groups":1.5}`,
		`{"max_routes_per_visit":null}`, `{"max_join_ids":"1"}`, `{"max_visits":1,"max_visits":2}`,
		`{"requests_per_minute":300}`, `{"high_auth_failures_per_hour":10}`, `{"max_visit":1}`, `{"login_paths":null}`, `{"login_paths":["/abc?a"]}`,
		`{"api_prefixes":["/abc"]}`, strings.Repeat(" ", 64<<10) + "{}",
	} {
		if code, out, diag := invoke(demoLog, "-", "--config", configFile(t, bad), "--events"); code != 1 || out != "" || diag == "" {
			t.Fatal("invalid config accepted", len(bad), code)
		}
	}
	const input = `{"max_visits":1,"login_paths":["/internal-entry"]}`
	cfg := configFile(t, input)
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(input)))
	for _, flag := range []string{"--json", "--events", "--jsonl"} {
		code, out, diag := invoke(demoLog, "-", cfg, "--config="+cfg, flag)
		if code != 2 || diag != "" || !strings.Contains(out, `"config_sha256":"`+digest+`"`) || strings.Contains(out, cfg) || strings.Contains(out, "internal-entry") || strings.Contains(out, `"skipped":1`) {
			t.Fatal("config provenance or input exclusion", flag, code, diag)
		}
	}
	code, out, _ := invoke(demoLog, "-", "--config", cfg, "--share", "--json")
	if code != 2 || strings.Contains(out, digest) || strings.Contains(out, "internal-entry") || !strings.Contains(out, `"omitted":1`) {
		t.Fatal("shared config output", out)
	}
	for _, args := range [][]string{{"-", "--config", cfg, "-o", cfg}, {cfg, "--config", cfg}, {"-", "--config", cfg, "--config", cfg}} {
		if code, _, _ := invoke(demoLog, args...); code != 1 {
			t.Fatal("config conflict", args)
		}
	}
	if b, err := os.ReadFile(cfg); err != nil || string(b) != input {
		t.Fatal("config overwritten")
	}
}

func TestConfiguredRoutesAndThresholds(t *testing.T) {
	cfg := configFile(t, `{"login_paths":["/Members/Enter"],"api_prefixes":["/service/"],"login_submissions":3,"api_targets":3,"bulk_downloads":3,"volume_mb":3}`)
	for _, tc := range []struct{ method, path, rule string }{
		{"POST", "/members/enter", "LOGIN-REPEAT"}, {"POST", "/login", "LOGIN-REPEAT"}, {"POST", "/members/enter/status", ""},
		{"GET", "/Service/item-%d", "API-HARVEST"}, {"GET", "/api/item-%d", "API-HARVEST"}, {"GET", "/services/item-%d", ""},
		{"GET", "/docs/file-%d.pdf", "BULK-DOWNLOAD"}, {"GET", "/download", "EXFIL-VOLUME"},
	} {
		var input strings.Builder
		for i := 1; i <= 3; i++ {
			path := strings.Replace(tc.path, "%d", fmt.Sprint(i), 1)
			size := 98
			if tc.rule == "EXFIL-VOLUME" {
				size = 1_000_000
			}
			fmt.Fprintf(&input, `{"ts":%d,"method":%q,"path":%q,"ip":"192.0.2.9","status":200,"size":%d,"user_agent":"Reader"}`+"\n", 1234+i, tc.method, path, size)
			if i == 3 && tc.rule != "" {
				doc := reviewJSON(t, input.String(), 2, "--config", cfg)
				c := doc.Triage.Incidents[0].Checks[0]
				if c.ID != tc.rule || c.Evidence.Line != 3 || !strings.Contains(c.Reason, " 3 ") {
					t.Fatal(tc.path, c.ID, c.Reason)
				}
			} else {
				reviewJSON(t, input.String(), 0, "--config", cfg)
			}
		}
		reviewJSON(t, input.String(), 0)
	}
}

func TestConfiguredAnalysisBudgets(t *testing.T) {
	const line = `{"ts":%d,"method":"GET","path":"/api/orders/%d","ip":"192.0.2.9","host":"shop.test","status":200,"size":98,"user_agent":"Reader","request_id":"%d"}` + "\n"
	first, second := fmt.Sprintf(line, 1234, 10, 1), fmt.Sprintf(line, 1295, 11, 2)
	for key, limit := range map[string]string{
		"max_routes_per_visit": "visit state", "max_baseline_paths": "route size and client index", "max_rotation_candidates": "IP rotation", "max_numeric_candidates": "IP rotation",
		"max_rotation_keys": "IP rotation",
	} {
		input := first + second
		if key == "max_rotation_keys" {
			input = first + strings.Replace(second, "orders", "books", 1)
		}
		cfg := configFile(t, `{"`+key+`":1}`)
		if code, out, _ := invoke(input, "-", "--strict", "--config", cfg, "--events"); code != 3 || !strings.Contains(out, limit) || !strings.Contains(out, `"partial":true`) {
			t.Fatal(key, code, out)
		}
	}
	file := filepath.Join(t.TempDir(), "part.log")
	if err := os.WriteFile(file, []byte(second), 0600); err != nil {
		t.Fatal(err)
	}
	doc := reviewJSON(t, first, 3, file, "--strict", "--config", configFile(t, `{"max_join_ids":1}`))
	if doc.Read.Correlation.Unindexed != 1 {
		t.Fatal(doc.Read.Correlation)
	}
	cfg := configFile(t, `{"visit_gap_minutes":1,"requests_per_minute":2,"burst_per_minute":3}`)
	for _, tc := range []struct {
		input  string
		levels []string
	}{
		{first + second, []string{"", ""}},
		{first + fmt.Sprintf(line, 1294, 11, 2), []string{"low"}},
		{first + first + first, []string{"medium"}},
	} {
		doc := reviewJSON(t, tc.input, 2, "--keyword", "orders", "--config", cfg)
		var levels []string
		for _, v := range doc.Triage.Incidents {
			level := ""
			for _, check := range v.Checks {
				if check.ID == "HIGH-RATE" {
					level = check.Priority
				}
			}
			levels = append(levels, level)
		}
		if !slices.Equal(levels, tc.levels) {
			t.Fatal(levels, tc.levels)
		}
	}
}

func TestConfiguredRefusalLevels(t *testing.T) {
	const row = `{"ts":1234,"method":"GET","path":"/profile","ip":"192.0.2.9","status":401,"user_agent":"Reader"}` + "\n"
	cfg := configFile(t, `{"auth_failures_per_hour":3,"high_auth_failures_per_hour":5}`)
	for i, level := range []string{"", "", "medium", "medium", "high"} {
		input := strings.Repeat(row, i+1)
		if level == "" {
			reviewJSON(t, input, 0, "--config", cfg)
			continue
		}
		v := reviewJSON(t, input, 2, "--config", cfg).Triage.Incidents[0]
		if v.Severity != level || v.Priority != "medium" || v.Checks[0].ID != "AUTH-FAIL" || !strings.Contains(v.SeverityReason, fmt.Sprintf(" %d ", v.Checks[0].Evidence.Line)) {
			t.Fatalf("wrong threshold or reason at %d rows, %s", i+1, v.SeverityReason)
		}
	}
}
