package cli

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTimelineAndFollowedAddresses(t *testing.T) {
	dir := t.TempDir()
	tmp := filepath.Join(dir, "tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", tmp)
	logPath := filepath.Join(dir, "access.log")
	log := strings.Join([]string{
		`198.51.100.7 - - [10/Nov/2026:10:00:00 +0000] "GET /.git/HEAD HTTP/1.1" 200 23 "-" "=HYPERLINK(""x"")"`,
		`198.51.100.7 - - [10/Nov/2026:10:00:01 +0000] "GET /.git/config HTTP/1.1" 200 92 "-" "=HYPERLINK(""x"")"`,
		`198.51.100.7 - - [10/Nov/2026:10:00:02 +0000] "GET /.git/index HTTP/1.1" 200 4096 "-" "=HYPERLINK(""x"")"`,
		`198.51.100.7 - - [10/Nov/2026:10:00:03 +0000] "GET /about HTTP/1.1" 200 900 "-" "=HYPERLINK(""x"")"`,
		`192.0.2.10 - - [10/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 10 "-" "Mozilla/5.0"`,
		`192.0.2.10 - - [10/Nov/2026:10:01:00 +0000] "GET /pricing HTTP/1.1" 200 10 "-" "Mozilla/5.0"`,
		`192.0.2.20 - - [10/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 10 "-" "Mozilla/5.0"`,
	}, "\n") + "\n"
	ipFile := filepath.Join(dir, "follow.txt")
	if err := os.WriteFile(logPath, []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ipFile, []byte("# case 42\n192.0.2.10\n203.0.113.250\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "review")
	code, _, diag := invoke("", logPath, "--timeline", "--ip-file", ipFile, "--ip", "2001:db8::/32", "-o", out)
	if code != 2 {
		t.Fatal(code, diag)
	}
	f, err := os.Open(filepath.Join(out, "timeline.csv"))
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(f).ReadAll()
	f.Close()
	if err != nil || len(rows) != 1+4+2 || rows[0][0] != "finding" {
		t.Fatalf("%v %v", err, rows)
	}
	for _, row := range rows[1:] {
		switch row[3] {
		case "198.51.100.7":
			// A formula is escaped, and the "-" of a missing Referer stays as logged.
			if row[0] != "F-0001" || row[1] != "" || !strings.HasPrefix(row[12], "'=") || row[11] != "-" {
				t.Errorf("flagged row %v", row)
			}
		case "192.0.2.10":
			if row[0] != "" || row[1] != "yes" {
				t.Errorf("followed row %v", row)
			}
		default:
			t.Errorf("unexpected row %v", row)
		}
	}
	var doc struct {
		Read struct {
			Watch []struct {
				Indicator string
				Seen      bool
				Requests  int
			}
			Timeline  struct{ Requests, Omitted int }
			Selection struct {
				IPWatch string `json:"ip_watch_sha256"`
			}
		}
	}
	b, _ := os.ReadFile(filepath.Join(out, "report.json"))
	if err := json.Unmarshal(b, &doc); err != nil || len(doc.Read.Watch) != 3 || doc.Read.Timeline.Requests != 6 || len(doc.Read.Selection.IPWatch) != 64 {
		t.Fatalf("%v %+v", err, doc.Read)
	}
	if w := doc.Read.Watch; w[0].Indicator != "2001:db8::/32" || w[0].Seen || w[1].Indicator != "192.0.2.10" || !w[1].Seen || w[1].Requests != 2 || w[2].Seen {
		t.Errorf("%+v", w)
	}
	if leftover, _ := os.ReadDir(tmp); len(leftover) != 0 {
		t.Errorf("temporary files remain: %v", leftover)
	}
	_, text, _ := invoke("", logPath, "--plain", "--ip", "192.0.2.10,203.0.113.250")
	if !strings.Contains(text, "1 of 2 followed addresses and networks seen.") || !strings.Contains(text, "203.0.113.250.") {
		t.Errorf("terminal report: %s", text)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{logPath, "--timeline"}, "add -o DIR"},
		{[]string{logPath, "--timeline", "-o", "x.json"}, "add -o DIR"},
		// --share keeps its error messages generic.
		{[]string{logPath, "--timeline", "--share", "-o", filepath.Join(dir, "s")}, "operation failed"},
		{[]string{logPath, "--ip", "192.0.2.1/8"}, "not canonical"},
	} {
		if code, _, diag := invoke("", tc.args...); code != 1 || !strings.Contains(diag, tc.want) {
			t.Errorf("%v: exit %d, %q, want %q", tc.args, code, diag, tc.want)
		}
	}
}

// An edge log records what the origin answered, the edge's action and a
// request ID to find the request in other logs. The timeline keeps them.
func TestTimelineKeepsEdgeFields(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "edge.json")
	line := `{"timestamp":"2026-11-10T10:00:00Z","ip":"198.51.100.9","observation_point":"edge","edge_action":"allow","method":"GET","path":"/.git/config","status":200,"origin_status":200,"request_id":"req-7f3a","user_agent":"curl/8"}` + "\n"
	if err := os.WriteFile(logPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "review")
	if code, _, diag := invoke("", logPath, "--timeline", "-o", out); code != 2 {
		t.Fatal(code, diag)
	}
	f, err := os.Open(filepath.Join(out, "timeline.csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatalf("%v %v", err, rows)
	}
	got := map[string]string{}
	for i, name := range rows[0] {
		got[name] = rows[1][i]
	}
	if got["status"] != "200" || got["origin_status"] != "200" || got["edge_action"] != "allow" || got["request_id"] != "req-7f3a" || got["observation_point"] != "edge" {
		t.Errorf("%v", got)
	}
}

// A report directory prints no summary, so an incomplete timeline says so
// on standard error.
func TestTimelineWarnsWhenIncomplete(t *testing.T) {
	var b strings.Builder
	for i := range 40 {
		fmt.Fprintf(&b, "198.51.100.%d - - [15/Dec/2026:09:%02d:%02d +0000] \"GET /api/orders/%d HTTP/1.1\" 200 512 \"-\" \"python-requests/2.31\"\n", 10+i%20, i/60, i%60, 10001+i)
	}
	code, _, diag := invoke(b.String(), "-", "--timeline", "-o", filepath.Join(t.TempDir(), "review"))
	if code != 2 || !strings.Contains(diag, "timeline.csv left out 1 rotation group: standard input cannot be read a second time") {
		t.Errorf("exit %d, %q", code, diag)
	}
}
