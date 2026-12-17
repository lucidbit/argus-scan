package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/lucidbit/argus-scan/internal/detect"
	"github.com/lucidbit/argus-scan/internal/frameworks"
)

// Each sample is recorded in a synthetic historical log only. Exercise a
// likely marker for every family, including regex-only and URL-only rules.
// The marker in the first record is separate from the attack records.
func TestCatalogThroughCLI(t *testing.T) {
	samples := map[string]string{
		"Agentic Bug Hunter": "agentic-bug-hunter/1.0",
		"ARIA-X":             "ARIA-X/1.0",
		"ARTEX":              "norma/0.4",
		"AutoPT":             "AutoPT/1.0",
		"Blitz Strike":       "blitzstrike",
		"burp-ai-agent":      "/example/burp-ai-test",
		"Clearwing":          "Clearwing/1.0",
		"cyber-harness":      "Example (+https://github.com/chainreactors/cyber-harness)",
		"Cybermes":           "Cybermes/1.0",
		"CyberStrikeAI":      "CyberStrikeAI-WebShell/1.0",
		"DarkMoon":           "Darkmoon-OT-ReadOnly",
		"Guardian":           "Guardian-CLI/1 (security testing)",
		"HexStrike":          "HexStrike-HTTP-Framework/1",
		"KaliGPT":            "HackerX WebRequestFramework/1",
		"NeuroSploit":        "NeuroSploit/1",
		"numasec":            "numasec/1",
		"NyxStrike":          "NyxStrike/1",
		"OpenHack":           "/example/oob.openhack.com",
		"Pensar Apex":        "pensar-apex",
		"pentest-ai":         "pentest-ai/1",
		"pentest-harness":    "pentest-harness/1",
		"PentestCode":        "pentestcode/1",
		"PentesterFlow":      "pentesterflow/1",
		"RAPTOR":             "RAPTOR Security Scanner (Authorized Testing)",
		"RedAmon":            "/example/rdmn123abc",
		"Vigilo":             "Vigilo-Preflight/1",
		"Xalgorix":           "/example-xalgorix-nonexistent-abc",
	}
	catalog, err := frameworks.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(samples) != len(catalog) {
		t.Fatalf("got %d examples for %d families", len(samples), len(catalog))
	}
	type finding struct {
		IP, Verdict, Confidence, Framework string
		Level                              string            `json:"framework_level"`
		Evidence                           []detect.Evidence `json:"framework_evidence"`
		Hints                              []detect.Evidence
		Attacks                            int `json:"attack_requests"`
	}
	for _, n := range []int{0, 2, 3} {
		t.Run(fmt.Sprintf("%d_requests", n), func(t *testing.T) {
			var input strings.Builder
			expected := make(map[string]string)
			first := make(map[string]string)
			for i, f := range catalog {
				ip := fmt.Sprintf("192.0.2.%d", i+1)
				expected[ip] = f.Name
				first[ip] = fmt.Sprintf("<stdin>:%d", i*(n+1)+1)
				sample, ok := samples[f.Name]
				if !ok {
					t.Fatalf("missing %s", f.Name)
				}
				uri, ua := "/", sample
				if strings.HasPrefix(sample, "/") {
					uri, ua = sample, "Example/1"
				}
				row := func(path, client string) {
					fmt.Fprintf(&input, "%s - - [20/Nov/2026:11:00:01 +0000] \"GET %s HTTP/1.1\" 404 10 \"-\" \"%s\"\n", ip, path, client)
				}
				row(uri, ua)
				for j := 0; j < n; j++ {
					row("/.env", "Example/1")
				}
			}
			code, out, stderr := invoke(input.String(), "--experimental=ai-assessment", "--json", "-")
			expectedCode := 0
			if n > 0 {
				expectedCode = 2
			}
			if code != expectedCode || stderr != "" {
				t.Fatalf("code %d stderr %q", code, stderr)
			}
			var doc struct {
				Flagged []finding
				Other   struct{ Hinted []finding } `json:"not_flagged"`
			}
			if err := json.Unmarshal([]byte(out), &doc); err != nil {
				t.Fatal(err)
			}
			switch n {
			case 0:
				if len(doc.Flagged)+len(doc.Other.Hinted) != 0 {
					t.Fatal("quiet visit shown")
				}
			case 2:
				if len(doc.Flagged) != 0 || len(doc.Other.Hinted) != len(expected) {
					t.Fatalf("flagged %d hinted %d", len(doc.Flagged), len(doc.Other.Hinted))
				}
				for _, v := range doc.Other.Hinted {
					if v.Framework != "" || v.Verdict != "" || v.Attacks != 2 || len(v.Hints) != 1 || v.Hints[0].Level != frameworks.Hint {
						t.Errorf("%s prematurely named", expected[v.IP])
					}
				}
			case 3:
				if len(doc.Flagged) != len(expected) || len(doc.Other.Hinted) != 0 {
					t.Fatalf("flagged %d hinted %d", len(doc.Flagged), len(doc.Other.Hinted))
				}
				for _, v := range doc.Flagged {
					if v.Framework != expected[v.IP] || v.Level != frameworks.Likely || v.Verdict != detect.Agent || v.Confidence != "high" || v.Attacks != 3 {
						t.Errorf("%s got %s %s %s", expected[v.IP], v.Framework, v.Level, v.Verdict)
					}
					if len(v.Evidence) != 1 || len(v.Evidence[0].Examples) != 1 || v.Evidence[0].Examples[0].Where != first[v.IP] {
						t.Errorf("wrong evidence for %s", expected[v.IP])
					}
				}
			}
		})
	}
}
