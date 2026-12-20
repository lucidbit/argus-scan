package scan

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lucidbit/argus-scan/internal/logs"
	"github.com/lucidbit/argus-scan/internal/triage"
)

func timelineRows(t *testing.T, r *Result) [][]string {
	t.Helper()
	var rows [][]string
	if err := r.Timeline.Write(func(v []string) error { rows = append(rows, v); return nil }, r.Review.Incidents); err != nil {
		t.Fatal(err)
	}
	return rows
}

// A busy visit splits into segments before its result is known. The
// timeline keeps every request of a flagged one and none of an ordinary one.
func TestTimelineAcrossSegments(t *testing.T) {
	var b strings.Builder
	start := time.Date(2026, 11, 10, 10, 0, 0, 0, time.UTC)
	stamp := func(d time.Duration) string { return start.Add(d).Format("02/Jan/2006:15:04:05 -0700") }
	for i := 0; i < 400; i++ {
		// The attacker reads Git objects, which ends in GIT-DUMP. The
		// reader browses at a person's pace.
		fmt.Fprintf(&b, "198.51.100.7 - - [%s] \"GET /.git/objects/%02x/%d HTTP/1.1\" 200 512 \"-\" \"curl/8\"\n", stamp(time.Duration(i)*time.Second), i%256, i)
		fmt.Fprintf(&b, "192.0.2.10 - - [%s] \"GET /page/%d HTTP/1.1\" 200 2048 \"-\" \"Mozilla/5.0\"\n", stamp(time.Duration(i)*10*time.Second), i%20)
	}
	l := defaults
	l.visit = 16 << 10
	watch, _ := ParseWatch("192.0.2.10")
	for _, tc := range []struct {
		watch *Watch
		rows  int
	}{{nil, 400}, {watch, 800}} {
		r, err := analyze(context.Background(), []logs.Input{{Path: "-"}}, strings.NewReader(b.String()), nil, l, Options{Timeline: true, Watch: tc.watch})
		if err != nil {
			t.Fatal(err)
		}
		if r.Segments == 0 {
			t.Fatal("the visits did not split")
		}
		rows := timelineRows(t, r)
		flagged, watched := 0, 0
		for _, row := range rows {
			switch {
			case row[0] != "" && row[3] == "198.51.100.7":
				flagged++
			case row[1] == "yes" && row[3] == "192.0.2.10" && row[0] == "":
				watched++
			default:
				t.Errorf("unexpected row %v", row)
			}
		}
		if len(rows) != tc.rows || flagged != 400 || r.Timeline.Rows() != tc.rows {
			t.Errorf("watch %v: %d rows, %d flagged, %d watched", tc.watch != nil, len(rows), flagged, watched)
		}
		r.Close()
	}
}

func TestTimelineRowLimit(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 50; i++ {
		fmt.Fprintf(&b, "198.51.100.7 - - [10/Nov/2026:10:00:%02d +0000] \"GET /.git/objects/%d HTTP/1.1\" 200 512 \"-\" \"curl/8\"\n", i, i)
	}
	cfg := triage.DefaultConfig()
	r, err := WithOptions(context.Background(), []logs.Input{{Path: "-"}}, strings.NewReader(b.String()), nil, Options{Timeline: true, TimelineRows: 20, Triage: triage.Options{Config: cfg}})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if rows := timelineRows(t, r); len(rows) != 20 || r.Timeline.Omitted != 30 {
		t.Errorf("%d rows, %d omitted", len(rows), r.Timeline.Omitted)
	}
}

func TestWatchListTallies(t *testing.T) {
	log := strings.Join([]string{
		`192.0.2.10 - - [10/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 10 "-" "Mozilla/5.0"`,
		`192.0.2.10 - - [10/Nov/2026:12:00:00 +0000] "GET /a HTTP/1.1" 200 10 "-" "Mozilla/5.0"`,
		`198.51.100.3 - - [10/Nov/2026:10:00:00 +0000] "GET /x HTTP/1.1" 200 10 "-" "Mozilla/5.0"`,
		`198.51.100.4 - - [10/Nov/2026:10:05:00 +0000] "GET /etc/passwd?f=../../../../etc/passwd HTTP/1.1" 200 10 "-" "curl/8"`,
	}, "\n")
	// An address inside a watched network counts for both entries.
	w, err := ParseWatch("192.0.2.10, 198.51.100.0/24\n203.0.113.250 # never\n2001:db8:dead::/48\n198.51.100.4 192.0.2.10/32")
	if err != nil {
		t.Fatal(err)
	}
	r, err := WithOptions(context.Background(), []logs.Input{{Path: "-"}}, strings.NewReader(log), nil, Options{Watch: w})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]WatchStat{}
	for _, s := range r.Watch {
		got[s.Indicator] = s
	}
	if s := got["192.0.2.10"]; !s.Seen || s.Requests != 2 || s.Visits != 2 || s.Addresses != 1 || s.Flagged != 0 {
		t.Errorf("address: %+v", s)
	}
	if s := got["198.51.100.0/24"]; !s.Seen || s.Requests != 2 || s.Addresses != 2 || s.Flagged != 1 {
		t.Errorf("network: %+v", s)
	}
	if s := got["198.51.100.4"]; !s.Seen || s.Requests != 1 || s.Addresses != 1 || s.Flagged != 1 {
		t.Errorf("address in a network: %+v", s)
	}
	if len(got) != 5 {
		t.Errorf("192.0.2.10/32 repeats 192.0.2.10: %d entries", len(got))
	}
	for _, never := range []string{"203.0.113.250", "2001:db8:dead::/48"} {
		if s := got[never]; s.Seen || s.Requests != 0 || s.First != nil {
			t.Errorf("%s: %+v", never, s)
		}
	}
	for _, bad := range []string{"", "192.0.2.300", "192.0.2.1/24", "fe80::1%eth0"} {
		if _, err := ParseWatch(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	// The limit counts distinct entries, so repeats of a full list pass.
	var full strings.Builder
	for i := range maxWatched {
		fmt.Fprintf(&full, "10.%d.%d.%d\n", i>>16, i>>8&255, i&255)
	}
	if _, err := ParseWatch(full.String() + "10.0.0.0\n"); err != nil {
		t.Errorf("a full list with a repeat: %v", err)
	}
	if _, err := ParseWatch(full.String() + "10.255.0.0\n"); err == nil {
		t.Error("accepted more than the limit")
	}
}
