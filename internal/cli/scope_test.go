package cli

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lucidbit/argus-scan/internal/logs"
)

func TestIndependentCoverage(t *testing.T) {
	event := func(hour int, host, point string) string {
		return fmt.Sprintf(`{"timestamp":"2026-12-10T%02d:00:00Z","ip":"192.0.2.37","host":%q,"observation_point":%q,"method":"GET","path":"/news","status":200,"user_agent":"Reader"}`+"\n", hour, host, point)
	}
	ends := event(10, "shop.test", "origin") + event(8, "shop.test", "origin")
	middle := event(9, "shop.test", "origin")
	file := filepath.Join(t.TempDir(), "middle.log")
	if err := os.WriteFile(file, []byte(middle), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, input  string
		args         []string
		code, visits int
		host         string
		source       int
	}{
		{"rotated", ends, []string{file}, 0, 1, "", 0},
		{"independent", ends, []string{file, "--separate-files"}, 4, 3, "shop.test", 1},
		{"other host", ends + event(9, "other.test", "origin"), nil, 4, 3, "shop.test", 0},
		{"other point", ends + event(9, "shop.test", "edge"), nil, 4, 3, "shop.test", 0},
		{"requested window", ends + event(9, "other.test", "origin"), []string{"--strict", "--since", "2026-12-10T08:00:00Z", "--until", "2026-12-10T10:00:01Z"}, 3, 3, "shop.test", 0},
		{"absent host", ends + middle, []string{"--app", "shop.test,absent.test"}, 4, 1, "absent.test", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, diag := invoke(tc.input, append([]string{"-", "--json"}, tc.args...)...)
			var result struct {
				Read struct {
					logs.Stats
					Partial           bool
					Addresses, Visits int
				}
				Coverage []logs.Day
			}
			if code != tc.code || diag != "" || json.Unmarshal([]byte(out), &result) != nil {
				t.Fatalf("exit %d want %d, %s", code, tc.code, diag)
			}
			r := result.Read
			if r.Addresses != 1 || r.Visits != tc.visits || r.Partial != (tc.code != 0) || len(r.Days) != 1 || len(result.Coverage) != 1 || r.Days[0] != result.Coverage[0] || r.Days[0].Observations != 3 {
				t.Fatalf("inconsistent coverage %+v", r)
			}
			if tc.code == 0 {
				if len(r.ScopeIssues) > 0 || r.Days[0].Grade != "adequate" {
					t.Fatal(r)
				}
				return
			}
			if len(r.ScopeIssues) == 0 || r.ScopeIssues[0].Host != tc.host || r.ScopeIssues[0].Source != tc.source || !r.Days[0].Gap || r.Days[0].Grade == "adequate" {
				t.Fatalf("unreported scope issue %+v", r)
			}
		})
	}
}

func TestKeywordProvenance(t *testing.T) {
	input := strings.Split(demoLog, "\n")[0]
	const term = "PrivateSearch"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(strings.ToLower(term))))
	for _, word := range []string{term, strings.ToLower(term)} {
		code, out, _ := invoke(input, "-", "--json", "--keyword", word)
		var doc struct {
			Read, Provenance struct{ Selection logs.Selection }
		}
		if code != 0 || json.Unmarshal([]byte(out), &doc) != nil || doc.Read.Selection.KeywordSHA != digest || doc.Provenance.Selection.KeywordSHA != digest || strings.Contains(strings.ToLower(out), strings.ToLower(term)) {
			t.Fatalf("missing or exposed keyword in report, exit %d", code)
		}
	}
	for _, args := range [][]string{{"-", "--json"}, {"-", "--json", "--share", "--keyword", term}} {
		_, out, _ := invoke(input, args...)
		if strings.Contains(out, "keyword_sha256") || strings.Contains(out, digest) || strings.Contains(strings.ToLower(out), strings.ToLower(term)) {
			t.Fatalf("unexpected keyword in %v", args)
		}
	}
}

func TestRoutineAccountActivity(t *testing.T) {
	for _, tc := range []struct {
		method   string
		paths    []string
		statuses []int
	}{
		{"POST", []string{"/register", "/mfa", "/login", "/mfa", "/coupon"}, []int{200, 200, 200, 200, 200}},
		{"GET", []string{"/downloads/guide.pdf"}, []int{401, 401, 401, 200}},
	} {
		var input strings.Builder
		for i, status := range tc.statuses {
			fmt.Fprintf(&input, `{"ts":%d,"ip":"192.0.2.37","host":"shop.test","observation_point":"origin","method":%q,"path":%q,"status":%d,"user_agent":"Reader","user":"customer"}`+"\n", 1234+i, tc.method, tc.paths[i%len(tc.paths)], status)
		}
		for _, args := range [][]string{{"-", "--json"}, {"-", "--json", "--experimental=ai-assessment"}} {
			if code, out, diag := invoke(input.String(), args...); code != 0 || diag != "" || !strings.Contains(out, `"findings":[]`) {
				t.Fatalf("unexpected finding on %s with %v, exit %d, %s", tc.paths[0], args, code, diag)
			}
		}
	}
}
