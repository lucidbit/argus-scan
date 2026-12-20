package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lucidbit/argus-scan/internal/triage"
)

// Requests as Apache and nginx logged them while public PHP2Shell scanners
// and exploits ran in the Argus lab, with documentation addresses.
func TestPHP2ShellAcrossReports(t *testing.T) {
	line := func(ip, second, method, target string, status int, agent string) string {
		return fmt.Sprintf("%s - - [18/Dec/2026:21:06:%s +0000] \"%s %s HTTP/1.1\" %d 195 \"-\" \"%s\"\n", ip, second, method, target, status, agent)
	}
	const browser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	const oom = "/index.php?q0000000=v&q0000001=v&q0000002=v&q0000003=v&q0000004=v"
	access := line("192.0.2.30", "01", "GET", "/index.php", 200, browser) +
		line("192.0.2.30", "02", "POST", "/index.php", 200, browser) +
		line("192.0.2.30", "03", "GET", "/lfi.php?page=home.php", 200, browser) +
		line("192.0.2.30", "04", "GET", "/download.php?file=/backups/sess_20261218_report.pdf", 200, browser) +
		line("198.51.100.21", "10", "POST", "/index.php", 200, "-") +
		line("198.51.100.21", "11", "POST", oom, 500, "-") +
		line("198.51.100.21", "12", "GET", "/index.php", 200, "-") +
		line("198.51.100.22", "13", "POST", oom, 413, "-") +
		line("198.51.100.22", "14", "POST", oom, 413, "-") +
		line("198.51.100.23", "15", "POST", "/index.php", 200, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/60.0.3112.113 Safari/537.36 PHP2Shell/1.0.0") +
		line("198.51.100.24", "16", "GET", "/lfi.php?page=/tmp/sess_exploitfeb7bfbfa78848319ad0", 200, "-") +
		line("198.51.100.25", "17", "GET", "/__php2shell_probe_00000000.php", 404, browser) +
		line("198.51.100.25", "18", "GET", "/?php2shell_probe=1", 200, browser) +
		line("198.51.100.26", "19", "GET", "/lfi.php", 200, "php2shellLP<?php echo 'php2shell_out_start';system('id');echo 'php2shell_out_end';?>")
	dir := t.TempDir()
	log := filepath.Join(dir, "access.log")
	if err := os.WriteFile(log, []byte(access), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "review")
	code, stdout, diag := invoke("", log, "--json", "-o", out)
	var doc struct {
		Read struct {
			Skipped int `json:"skipped"`
		} `json:"read"`
		Triage triage.Report `json:"triage"`
	}
	if code != 2 || json.Unmarshal([]byte(stdout), &doc) != nil || doc.Read.Skipped != 0 {
		t.Fatal(code, diag, doc.Read.Skipped)
	}
	byIP := map[string]triage.Incident{}
	for _, v := range doc.Triage.Incidents {
		byIP[v.IP] = v
	}
	if v, ok := byIP["192.0.2.30"]; ok {
		t.Fatalf("benign visit flagged: %+v", v.Checks)
	}
	for ip, want := range map[string]struct {
		level, label string
		commands     []string
	}{
		"198.51.100.21": {"exploit", "PHP2Shell exploit attempt · CVE-2026-109618, CVE-2026-109619 · CISA KEV (1 request)", nil},
		"198.51.100.22": {"exploit", "PHP2Shell exploit attempt · CVE-2026-109618, CVE-2026-109619 · CISA KEV (2 requests)", nil},
		"198.51.100.23": {"probe", "PHP2Shell probe · CVE-2026-109618, CVE-2026-109619 · CISA KEV (1 request)", nil},
		"198.51.100.24": {"exploit", "PHP2Shell exploit attempt · CVE-2026-109618, CVE-2026-109619 · CISA KEV (1 request)", nil},
		"198.51.100.25": {"probe", "PHP2Shell probe · CVE-2026-109618, CVE-2026-109619 · CISA KEV (2 requests)", nil},
		"198.51.100.26": {"probe", "PHP2Shell probe · CVE-2026-109618, CVE-2026-109619 · CISA KEV (1 request)", []string{"id"}},
	} {
		v, ok := byIP[ip]
		if !ok || len(v.Exploits) != 1 || v.Exploits[0].Level != want.level || v.Checks[0].ID != "PHP2SHELL" || !slices.Equal(v.Exploits[0].Commands, want.commands) {
			t.Fatalf("%s: %+v", ip, v)
		}
		// A combined log does not say whether a proxy answered, so its
		// statuses neither raise nor lower the priority.
		if x := v.Exploits[0]; x.PossibleSuccess+x.LikelySuccess+x.Rejected != 0 {
			t.Errorf("%s: outcome from a status of unknown origin: %+v", ip, x)
		}
		if !strings.Contains(v.Next, "session.upload_progress.enabled=0") {
			t.Errorf("%s: next step %q", ip, v.Next)
		}
		html, err := os.ReadFile(filepath.Join(out, "report.html"))
		if err != nil || !strings.Contains(string(html), `<b class="exploit">`+want.label+`</b>`) {
			t.Errorf("%s: missing %q in HTML", ip, want.label)
		}
	}
}

// With the origin known, a 500 to the memory-exhaustion request is a
// possible success and a 413 a rejection.
func TestPHP2ShellOutcomeAtOrigin(t *testing.T) {
	line := func(ip string, second, status int) string {
		return fmt.Sprintf(`{"timestamp":"2026-12-18T21:08:%02dZ","ip":%q,"host":"shop.test","observation_point":"origin","method":"POST","path":"/index.php","query":"q0000000=v&q0000001=v&q0000002=v&q0000003=v&q0000004=v","status":%d,"user_agent":"-"}`+"\n", second, ip, status)
	}
	log := filepath.Join(t.TempDir(), "origin.json")
	if err := os.WriteFile(log, []byte(line("198.51.100.31", 1, 500)+line("198.51.100.32", 2, 413)+line("198.51.100.32", 3, 413)), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, diag := invoke("", log, "--json")
	var doc struct {
		Triage triage.Report `json:"triage"`
	}
	if code != 2 || json.Unmarshal([]byte(stdout), &doc) != nil {
		t.Fatal(code, diag)
	}
	byIP := map[string]triage.Incident{}
	for _, v := range doc.Triage.Incidents {
		byIP[v.IP] = v
	}
	if v := byIP["198.51.100.31"]; len(v.Exploits) != 1 || v.Exploits[0].PossibleSuccess != 1 || v.Priority != "high" || !strings.Contains(v.Checks[0].Reason, "ran out of memory") {
		t.Errorf("500: %+v", v)
	}
	if v := byIP["198.51.100.32"]; len(v.Exploits) != 1 || v.Exploits[0].Rejected != 2 || v.Priority != "low" || strings.Contains(v.Checks[0].Reason, "win32") || !strings.Contains(v.Checks[0].Reason, "client_max_body_size") {
		t.Errorf("413: %+v", v)
	}
}
