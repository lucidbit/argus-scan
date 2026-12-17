package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lucidbit/argus-scan/internal/detect"
	"github.com/lucidbit/argus-scan/internal/logs"
	"github.com/lucidbit/argus-scan/internal/scan"
)

func TestHeadings(t *testing.T) {
	folder := filepath.Join("var", "log", "nginx")
	paths := make([]string, 89)
	for i := range paths {
		paths[i] = filepath.Join(folder, fmt.Sprintf("access.%d.gz", i))
	}
	var b bytes.Buffer
	if err := Header(&b, paths, true, false, false); err != nil {
		t.Fatal(err)
	}
	if b.String() != "Argus "+Version+"\n  Logs       89 logs in "+folder+"\n" {
		t.Error(b.String())
	}
	b.Reset()
	Header(&b, []string{"a", "-", "b", "c"}, false, false, true)
	if strings.Contains(b.String(), "█") || !strings.Contains(b.String(), "####") || !strings.Contains(b.String(), "Logs       a\n             standard input\n             and 2 more") {
		t.Error(b.String())
	}
	b.Reset()
	Header(&b, []string{"-"}, false, true, false)
	if !strings.Contains(b.String(), "\x1b[96;1m█") {
		t.Error("no banner colour")
	}
}

func TestTimeFormatting(t *testing.T) {
	a := time.Date(2026, 11, 20, 23, 50, 5, 0, time.UTC)
	for _, tc := range []struct {
		minutes int
		oneDay  bool
		want    string
	}{
		{0, true, "23:50"}, {8, true, "23:50-23:58"}, {8, false, "11-20 23:50-23:58"}, {20, false, "11-20 23:50 to 11-21 00:10"},
	} {
		if got := span(a, a.Add(time.Duration(tc.minutes)*time.Minute), tc.oneDay); got != tc.want {
			t.Error(got)
		}
	}
	if series([]string{"a", "b", "c"}) != "a, b, and c" || series([]string{"a", "b"}) != "a and b" || sentences([]string{"one part, with a comma", "two"}) != "one part, with a comma. Two" {
		t.Error("bad list")
	}
}

func TestPossibleAndClues(t *testing.T) {
	start := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	v := &detect.Visit{IP: "192.0.2.1", Verdict: detect.Possible, Confidence: "low", First: start, Last: start.Add(59 * time.Second), Requests: 309, AttackRequests: 7, ClientOrder: []string{"Fuzz Faster U Fool v2.1.0-dev", "curl/8.5.0"}, Reasons: []string{"two clients"}, Exposure: &detect.Exposure{Statuses: map[int]int{200: 7}}}
	r := &scan.Result{ExperimentalAI: true, Flagged: []*detect.Visit{v}, Stats: logs.Stats{Requests: 309, Lines: 309}, Visits: 1, Addresses: 1}
	var b bytes.Buffer
	if err := Findings(&b, r, false, true); err != nil {
		t.Fatal(err)
	}
	flat := strings.Join(strings.Fields(b.String()), " ")
	for _, want := range []string{"no visit met the agent threshold, but 1 possible AI agent", "1 192.0.2.1 low unknown 10:00 none", "Why Argus suspects an AI agent", "Tools: Fuzz Faster U Fool and curl", "59 seconds", "answered all 7 of its matching requests", "a hint to look into, not a verdict"} {
		if !strings.Contains(flat, want) {
			t.Errorf("missing %q", want)
		}
	}
	b.Reset()
	Findings(&b, r, true, false)
	if !strings.Contains(b.String(), "\x1b[36mlow\x1b[0m") || strings.Contains(b.String(), "Why Argus") {
		t.Error("summary colour or details")
	}
}

func TestCoverageWarnings(t *testing.T) {
	r := &scan.Result{Stats: logs.Stats{Lines: 12, Requests: 10, Unread: []string{filepath.Join("logs", "other")}, Errors: map[string]string{"broken": "short read"}}}
	var b bytes.Buffer
	Findings(&b, r, false, false)
	for _, want := range []string{"12 lines read", "Skipped 1 file", "broken: short read"} {
		if !strings.Contains(b.String(), want) {
			t.Error(want)
		}
	}
}

func TestOptionalFields(t *testing.T) {
	o := source(&detect.Visit{Private: true, Timing: detect.Timing{Bursts: 1}})
	data, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{`"median_pause_s":null`, `"address":"private"`, `"attack_kinds":{}`, `"hints":[]`, `"attack_examples":[]`, `"verdict":null`} {
		if !bytes.Contains(data, []byte(part)) {
			t.Error(part)
		}
	}
}
