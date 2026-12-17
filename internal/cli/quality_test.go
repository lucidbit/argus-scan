package cli

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestExpandedAssessmentIsOptIn(t *testing.T) {
	var base struct {
		Read, Triage json.RawMessage
		Flagged      []json.RawMessage
		Experimental bool `json:"experimental_ai"`
	}
	opt := base
	code, out, diag := invoke("", fixture, "--strict", "--json")
	if diag != "" || json.Unmarshal([]byte(out), &base) != nil || base.Experimental || len(base.Flagged) != 0 {
		t.Fatalf("default exposed %d experimental decisions (%s)", len(base.Flagged), diag)
	}
	if strings.Contains(out, "AI-AGENT-ATTACK") || !strings.Contains(out, "TESTING-MARKER") || !strings.Contains(out, "ARTEX-UA") {
		t.Error("default marker should describe the observation without attributing it")
	}
	second, out, diag := invoke("", fixture, "--strict", "--json", "--experimental", "ai-assessment")
	if diag != "" || json.Unmarshal([]byte(out), &opt) != nil || !opt.Experimental || len(opt.Flagged) == 0 ||
		second != code || !reflect.DeepEqual(base.Triage, opt.Triage) || !reflect.DeepEqual(base.Read, opt.Read) {
		t.Fatalf("experimental assessment changed the review, %d vs %d (%s)", code, second, diag)
	}
	for _, mode := range []string{"--jsonl", "--plain", "--details"} {
		_, out, _ = invoke("", fixture, mode)
		for _, phrase := range []string{`"type":"framework"`, `"type":"hint"`, "agent threshold", "probably in", "Experimental AI assessment", "visits consistent with agent activity"} {
			if strings.Contains(out, phrase) {
				t.Fatalf("unexpected %q in %s", phrase, mode)
			}
		}
	}
	if code, _, _ := invoke("", fixture, "--experimental=other"); code != 1 {
		t.Error("unknown experiment accepted")
	}
}

func TestSamePhysicalInputCountedOnce(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "one.log")
	alias := filepath.Join(root, "two.log")
	if err := os.WriteFile(file, []byte(demoLog), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(file, alias); err != nil {
		t.Skip(err)
	}
	code, out, diag := invoke("", file, root, file, "--json")
	var result struct {
		Read struct {
			Requests int
			Files    []json.RawMessage
		}
	}
	if code != 2 || diag != "" || json.Unmarshal([]byte(out), &result) != nil || result.Read.Requests != 5 || len(result.Read.Files) != 1 {
		t.Fatalf("counted %d requests in %d inputs", result.Read.Requests, len(result.Read.Files))
	}
}

const loginLine = `{"timestamp":"2026-12-01T09:00:%02d.056Z","host":"app.test","ip":"192.0.2.33","method":"POST","path":"/login","user_agent":"TestClient","size":234,"observation_point":"edge","edge_status":403,"edge_action":"block"}` + "\n"

func TestBlockedAuthenticationPrecedence(t *testing.T) {
	var input strings.Builder
	for i := 0; i < 50; i++ {
		fmt.Fprintf(&input, loginLine, i)
	}
	code, out, diag := invoke(input.String(), "-", "--json")
	var result struct {
		Triage struct {
			Incidents []struct {
				Priority string
				Why      string `json:"priority_reason"`
			}
		}
	}
	if code != 2 || diag != "" || json.Unmarshal([]byte(out), &result) != nil || len(result.Triage.Incidents) != 1 {
		t.Fatal("expected one episode", code, diag)
	}
	item := result.Triage.Incidents[0]
	if item.Priority != "low" || !strings.Contains(item.Why, "blocked at the edge") {
		t.Fatalf("all edge blocks ranked %q because %q", item.Priority, item.Why)
	}
}

const edgeLine = `{"timestamp":"2026-12-01T11:00:00.025+02:00","host":"app.test","ip":"192.0.2.2","method":"GET","path":"/.env?view=one","user_agent":"Example","observation_point":"edge","edge_status":202,"edge_action":"allow","request_id":"req-001"}`
const originLine = `{"timestamp":"2026-12-01T09:00:01.000000005Z","host":"APP.TEST","remote_addr":"192.0.2.2","method":"GET","path":"/.env?view=one","user_agent":"Example","observation_point":"origin","status":403,"request_id":"req-001"}`

func TestCrossSourceOutcomes(t *testing.T) {
	type evidence struct {
		Where, Peer, IP, URI string
		Status               *int
		Origin               int `json:"origin_status"`
		Edge                 *struct {
			Status int `json:"edge_status"`
			Where  string
			Action string `json:"edge_action"`
		}
	}
	for _, tc := range []struct {
		name, edge, origin, reason  string
		requests, joined, ambiguous int
		args                        []string
	}{
		{"join", edgeLine, originLine, "Unique", 1, 1, 0, nil},
		{"disjoint", edgeLine, originLine, "", 2, 0, 0, []string{"--separate-files"}},
		{"target conflict", edgeLine, strings.Replace(originLine, "view=one", "view=two", 1), "target", 2, 0, 1, nil},
		{"client conflict", edgeLine, strings.Replace(originLine, "192.0.2.2", "192.0.2.4", 1), "client", 2, 0, 1, nil},
		{"time conflict", edgeLine, strings.Replace(originLine, "09:00:01.", "09:00:07.", 1), "timestamps", 2, 0, 1, nil},
		{"block conflict", strings.Replace(edgeLine, "allow", "block", 1), originLine, "outcomes", 2, 0, 1, nil},
		{"third reuse", edgeLine, originLine + "\n" + originLine, "reused", 3, 0, 1, nil},
		{"other host", edgeLine, strings.Replace(originLine, "APP.TEST", "other.test", 1), "", 2, 0, 0, nil},
		{"no identifier", strings.Replace(edgeLine, "req-001", "-", 1), originLine, "", 2, 0, 0, nil},
		{"no provenance", edgeLine, strings.Replace(originLine, `"origin"`, `"unknown"`, 1), "separate sources", 2, 0, 1, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, line := range map[string]string{"a.log": tc.edge, "b.log": tc.origin} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(line+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			args := append([]string{dir, "--json", "--strict"}, tc.args...)
			code, out, diag := invoke("", args...)
			var doc struct {
				Read struct {
					Requests, Observations int
					Correlation            struct {
						Joined    int
						Ambiguous int `json:"ambiguous_ids"`
						Examples  []struct {
							Reason       string
							Observations []evidence
						}
					}
				}
				Triage struct {
					Incidents []struct {
						Requests int
						Priority string
						Checks   []struct{ Evidence evidence }
					}
				}
			}
			expected := 2
			if tc.ambiguous > 0 {
				expected = 3
			}
			if code != expected || diag != "" || json.Unmarshal([]byte(out), &doc) != nil {
				t.Fatal(code, diag)
			}
			c := doc.Read.Correlation
			if c.Joined != tc.joined || c.Ambiguous != tc.ambiguous || doc.Read.Requests != tc.requests || doc.Read.Observations != tc.requests+tc.joined {
				t.Fatalf("invalid join %v", doc.Read)
			}
			if tc.reason != "" && (len(c.Examples) != 1 || !strings.Contains(c.Examples[0].Reason, tc.reason)) {
				t.Fatalf("missing reason %q", tc.reason)
			}
			originStatus := 403
			if tc.name == "no provenance" {
				originStatus = 0
			}
			counted := 0
			for _, item := range doc.Triage.Incidents {
				counted += item.Requests
				e := item.Checks[0].Evidence
				if strings.HasPrefix(e.Where, "a.log:") {
					if *e.Status != 202 || e.Origin != 0 || e.Edge != nil || item.Priority == "high" {
						t.Fatalf("misleading edge evidence %+v", e)
					}
				} else if *e.Status != 403 || e.Origin != originStatus || (e.Edge != nil) != (tc.joined > 0) {
					t.Fatalf("wrong origin evidence %+v", e)
				}
				if tc.joined > 0 && (e.Edge.Status != 202 || e.Edge.Where != "a.log:1" || e.Edge.Action != "allow") {
					t.Error("lost edge provenance")
				}
			}
			if counted != tc.requests {
				t.Fatalf("counted %d times", counted)
			}
			if tc.ambiguous > 0 {
				rows := c.Examples[0].Observations
				if len(rows) != tc.requests || *rows[0].Status != 202 || rows[0].Origin != 0 || rows[1].Origin != originStatus || rows[1].Edge != nil {
					t.Fatal("crossed outcomes in explanation")
				}
			}
		})
	}
}

func TestWindowTrustAndCoverage(t *testing.T) {
	proxy := strings.Replace(originLine, `"192.0.2.2"`, `"10.1.1.9","x_forwarded_for":"198.51.100.9, 192.0.2.8, 10.1.1.7"`, 1)
	in := strings.Replace(proxy, "09:00:01", "10:00:02", 1) + "\r\n" + proxy + "\n" + strings.Replace(proxy, "12-01", "12-03", 1) + "\n" + strings.Replace(proxy, "APP.TEST", "other.test", 1) + "\n"
	args := []string{"-", "--json", "--strict", "--app=App.Test", "--since", "2026-12-01T09:00:01Z", "--until=2026-12-03", "--format", "json"}
	for _, trusted := range []bool{false, true} {
		ip := "10.1.1.9"
		if trusted {
			ip = "192.0.2.8"
			args = append(args, "--trusted-proxies", "10.0.0.0/8")
		}
		code, out, diag := invoke(in, args...)
		var doc struct {
			Read struct {
				Requests, Late, Excluded int
				Days                     []struct {
					Grade string
					Gap   bool `json:"gap_over_one_hour"`
				}
			}
			Triage struct {
				Incidents []struct {
					Checks []struct {
						Evidence struct {
							IP, Peer, Time string
							Offset         int
							Precision      string `json:"time_precision"`
						}
					}
				}
			}
		}
		if code != 3 || diag != "" || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Triage.Incidents) != 2 {
			t.Fatal(code, diag, out)
		}
		r := doc.Read
		if r.Requests != 2 || r.Late != 1 || r.Excluded != 2 || len(r.Days) != 2 || r.Days[0].Grade != "partial" || !r.Days[0].Gap || r.Days[1].Grade != "insufficient" {
			t.Fatalf("bad coverage %+v", r)
		}
		e := doc.Triage.Incidents[0].Checks[0].Evidence
		if e.IP != ip || e.Peer != "10.1.1.9" || e.Time != "2026-12-01T09:00:01.000000005Z" || e.Precision != "nanosecond" || e.Offset != len(proxy)+2 {
			t.Fatalf("bad provenance %+v", e)
		}
	}
	for _, option := range []string{"--format=other", "--app=,", "--trusted-proxies=10.1.1.1/8", "--since=2027-01-01", "--until=no"} {
		if code, _, _ := invoke(in, append(args, option)...); code != 1 {
			t.Error(option)
		}
	}
}

func TestAllowListBeforeAnalysis(t *testing.T) {
	dir := t.TempDir()
	allow := filepath.Join(dir, "allow.txt")
	values := "192.0.2.11 2026-12-15 2026-12-15\n192.0.2.12 revoked\n"
	for name, data := range map[string]string{allow: values, filepath.Join(dir, "logs.txt"): demoLog} {
		if err := os.WriteFile(name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	code, out, diag := invoke("", dir, "--allow", allow, "--json", "--memory-limit=256MiB")
	var result struct {
		Read struct {
			Requests, Skipped int
			Allowed           int `json:"allowed_observations"`
			Selection         struct {
				Hash  string `json:"allow_sha256"`
				Limit int64  `json:"memory_limit_bytes"`
			}
		}
		Triage struct {
			Total  int
			Groups []any `json:"possible_ip_rotation"`
		}
	}
	if code != 2 || diag != "" || json.Unmarshal([]byte(out), &result) != nil || result.Read.Allowed != 2 || result.Read.Skipped != 0 || result.Read.Requests != 3 ||
		result.Read.Selection.Limit != 256<<20 || result.Read.Selection.Hash != fmt.Sprintf("%x", sha256.Sum256([]byte(values))) || result.Triage.Total != 1 || len(result.Triage.Groups) != 0 {
		t.Fatal(code, diag, result)
	}
	if code, _, _ := invoke("", dir, "--allow", allow, "-o", allow); code != 1 {
		t.Error("allowlist output alias accepted")
	}
	for _, arg := range []string{"80MiB", "n/a", "-1", "30000GiB", "1024xx"} {
		if code, _, _ := invoke("", "demo", "--memory-limit", arg); code != 1 {
			t.Error(arg)
		}
	}
}

func TestShowNeedsUnchangedSource(t *testing.T) {
	var compressed bytes.Buffer
	w := gzip.NewWriter(&compressed)
	fmt.Fprintln(w, "bad line")
	fmt.Fprintln(w, strings.Replace(edgeLine, "view=one", "token=short", 1))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	ref := fmt.Sprintf("%x:2", sha256.Sum256(compressed.Bytes()))
	code, out, err := invoke(compressed.String(), "show", ref, "-")
	if code != 0 || err != "" || strings.Contains(out, "short") || !strings.Contains(out, "req-001") {
		t.Error(code, err, out)
	}
	for _, in := range []string{demoLog, compressed.String()[:compressed.Len()-2], ""} {
		if code, out, _ := invoke(in, "show", ref, "-"); code != 1 || out != "" {
			t.Error("unverified evidence")
		}
	}
	code, out, err = invoke(strings.Repeat(edgeLine+"\n", 500)+"bad\n", "formats", "detect", "-")
	if code != 0 || err != "" || !strings.Contains(out, "json:500") || strings.Contains(out, "req-001") {
		t.Fatal(code, out, err)
	}
	if code, _, _ := invoke(edgeLine+"\n"+demoLog, "formats", "detect", "-"); code != 1 {
		t.Error("ambiguous sample accepted")
	}
}
