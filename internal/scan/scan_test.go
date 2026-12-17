package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/lucidbit/argus-scan/internal/detect"
	"github.com/lucidbit/argus-scan/internal/logs"
	"github.com/lucidbit/argus-scan/internal/triage"
)

const fixture = "../../tests/fixtures/access.log"

func TestSyntheticDecisions(t *testing.T) {
	files, err := logs.Expand([]string{fixture})
	if err != nil {
		t.Fatal(err)
	}
	result, err := WithOptions(context.Background(), files, nil, nil, Options{ExperimentalAI: true})
	if err != nil {
		t.Fatal(err)
	}
	if result.Stats.Lines != 1013 || result.Stats.Requests != 1013 || result.Addresses != 26 || result.Visits != 26 || result.OtherAddresses != 15 || result.OtherRequests != 676 || result.WithAttacks != 8 {
		t.Fatalf("unexpected counts %+v", result)
	}
	expected := map[string]string{
		"203.0.113.10": "high/", "203.0.113.20": "high/likely", "203.0.113.30": "high/confirmed",
		"203.0.113.31": "/confirmed", "203.0.113.40": "high/", "203.0.113.50": "medium/",
		"203.0.113.60": "high/likely", "203.0.113.70": "high/likely", "203.0.113.83": "medium/",
		"203.0.113.90": "high/", "10.20.0.7": "medium/",
	}
	sum := result.OtherRequests
	byIP := map[string]*detect.Visit{}
	for _, v := range result.Flagged {
		sum += v.Requests
		byIP[v.IP] = v
		if expected[v.IP] != v.Confidence+"/"+v.Level {
			t.Errorf("%s got %s/%s", v.IP, v.Confidence, v.Level)
		}
		if v.Level != "" && v.Framework != "ARTEX" || v.Level == "" && v.Framework != "" {
			t.Error(v.IP, v.Framework)
		}
		delete(expected, v.IP)
	}
	if len(expected) > 0 || sum != 1013 {
		t.Fatalf("missing %v, accounted for %d", expected, sum)
	}
	label := byIP["203.0.113.31"]
	if label.Verdict != detect.Label || label.Exposure != nil || label.AttackRequests != 0 {
		t.Errorf("label %+v", label)
	}
	if len(result.Hinted) != 1 || result.Hinted[0].IP != "198.51.100.55" || result.Hinted[0].AttackRequests != 2 {
		t.Errorf("hinted %+v", result.Hinted)
	}
	if v := byIP["10.20.0.7"]; len(v.Linked) != 0 || len(v.Hints) != 1 || !strings.Contains(v.Hints[0].What, "10.20.0.3") {
		t.Error("private peer timing must stay a clue")
	}
	for addr, what := range map[string]string{
		"203.0.113.60": "6 single GETs from Go-http-client/1.1, 4 of them in one second",
		"203.0.113.70": "40 s before the attack began",
	} {
		ev := byIP[addr].Evidence
		if len(ev) != 1 || !strings.Contains(ev[0].What, what) {
			t.Errorf("%s evidence %+v", addr, ev)
		}
	}
	if len(byIP["203.0.113.83"].Posing) != 1 {
		t.Error("missing browser clue")
	}
	hints := byIP["203.0.113.40"].Hints
	if len(hints) != 2 || !strings.Contains(hints[0].What, "names ARTEX") || !strings.HasPrefix(hints[1].What, "198.51.100.70") {
		t.Error(hints)
	}
}

func temporaryRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, key := range []string{"TMPDIR", "TEMP", "TMP"} {
		t.Setenv(key, root)
	}
	return root
}

func assertEmpty(t *testing.T, root string) {
	t.Helper()
	if items, err := os.ReadDir(root); err != nil || len(items) > 0 {
		t.Fatalf("temporary files %v %v", items, err)
	}
}

func TestSpillMatchesInMemory(t *testing.T) {
	root := temporaryRoot(t)
	input, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(input)), "\n")
	slices.Reverse(lines)
	files := []logs.Input{{Path: "-"}}
	read := func(l limits) *Result {
		t.Helper()
		r, err := runScan(context.Background(), files, strings.NewReader(strings.Join(lines, "\n")), nil, l)
		if err != nil {
			t.Fatal(err)
		}
		assertEmpty(t, root)
		return r
	}
	want := read(defaults)
	small := defaults
	small.run = 16 << 10
	got := read(small)
	if !reflect.DeepEqual(got, want) {
		t.Fatal("external sort changed the report")
	}
}

func line(hour, sec int, uri, agent string) string {
	return fmt.Sprintf("192.0.2.7 - - [20/Nov/2026:%02d:00:%02d +0000] \"GET %s HTTP/1.1\" 404 32 \"-\" \"%s\"\n", hour, sec, uri, agent)
}

func TestVisitGapAndStableTies(t *testing.T) {
	data := line(11, 0, "/later", "-") + line(10, 0, "/first", "ARTEX-Assessment/1") + line(12, 1, "/after", "-") + line(10, 0, "/second", "ARTEX-Assessment/1") + line(14, 2, "/.env", "-")
	l := defaults
	l.run = 1
	r, err := runScan(context.Background(), []logs.Input{{Path: "-"}}, strings.NewReader(data), nil, l)
	if err != nil {
		t.Fatal(err)
	}
	if r.Addresses != 1 || r.Visits != 3 || r.OtherVisits != 2 || r.OtherAddresses != 1 || r.WithAttacks != 1 || len(r.Flagged) != 1 || r.Flagged[0].Requests != 3 {
		t.Fatalf("%+v", r)
	}
	ex := r.Flagged[0].Evidence[0].Examples
	if len(ex) != 2 || ex[0].Path != "/first" || ex[1].Path != "/second" {
		t.Error(ex)
	}
}

func TestLimitsAndCancellationCleanUp(t *testing.T) {
	for _, name := range []string{"disk", "runs", "visit", "cancel"} {
		t.Run(name, func(t *testing.T) {
			root := temporaryRoot(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			l := defaults
			l.run = 1
			switch name {
			case "disk":
				l.disk = 1
			case "runs":
				l.runs = 1
			case "visit":
				l.visit = 10
			}
			progress := func(stage, msg string) {
				if name == "cancel" && stage == "Sorting" {
					cancel()
				}
			}
			data := strings.Repeat(line(10, 0, "/", "ARTEX-Assessment/1"), 5)
			r, err := runScan(ctx, []logs.Input{{Path: "-"}}, strings.NewReader(data), progress, l)
			if err == nil || r != nil {
				t.Fatalf("got %v %v", r, err)
			}
			if name == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			assertEmpty(t, root)
		})
	}
}

func TestAddressOrderAcrossRotations(t *testing.T) {
	root := temporaryRoot(t)
	// The first occurrence of .7 is an unflagged, later visit. Report
	// order should still use that position after the disk merge.
	file := filepath.Join(t.TempDir(), "first.log")
	if err := os.WriteFile(file, []byte(line(20, 0, "/", "client")), 0600); err != nil {
		t.Fatal(err)
	}
	files, err := logs.Expand([]string{file, "-"})
	if err != nil {
		t.Fatal(err)
	}
	other := strings.Replace(line(10, 0, "/", "ARTEX-Assessment/1"), "192.0.2.7", "192.0.2.1", 1)
	input := other + line(9, 0, "/", "ARTEX-Assessment/1")
	l := defaults
	l.run = 1
	result, err := runScan(context.Background(), files, strings.NewReader(input), nil, l)
	if err != nil {
		t.Fatal(err)
	}
	assertEmpty(t, root)
	if len(result.Flagged) != 2 || result.OtherVisits != 1 || result.Flagged[0].IP != "192.0.2.1" || result.Flagged[0].AddressOrder != 2 || result.Flagged[1].AddressOrder != 1 {
		t.Fatalf("wrong retained order for %+v", result)
	}
	if got := result.Flagged[1].Evidence[0].Examples[0].Where; got != "<stdin>:2" {
		t.Errorf("wrong original line %s", got)
	}
}

func TestStreamCompletesVisitsAcrossDiskAndSegmentBoundaries(t *testing.T) {
	root := temporaryRoot(t)
	const row = `192.0.2.1 - - [15/Dec/2026:09:00:00 +0000] "GET /newsletter HTTP/1.1" 200 98 "-" "TestClient"` + "\n"
	input := strings.Repeat(row, 5) + strings.Replace(row, "192.0.2.1", "192.0.2.2", 1)
	l := defaults
	l.run, l.visit = 1, 900
	stop := errors.New("writer stopped")
	for _, failure := range []error{nil, stop} {
		var counts []int
		o := Options{Triage: triage.Options{Keyword: "newsletter"}, OnIncident: func(v *triage.Incident) error {
			counts = append(counts, v.Requests)
			return failure
		}}
		r, err := analyze(context.Background(), []logs.Input{{Path: "-"}}, strings.NewReader(input), nil, l, o)
		assertEmpty(t, root)
		if !errors.Is(err, failure) {
			t.Fatal(err)
		}
		if failure != nil {
			if !slices.Equal(counts, []int{5}) || r != nil {
				t.Fatal("writer failure ignored", counts)
			}
		} else if !slices.Equal(counts, []int{5, 1}) || r.Segments != 4 || r.Review.Total != 2 || r.Review.Omitted != 0 || len(r.Review.Incidents) != 0 {
			t.Fatal("stream duplicated or retained findings", counts, r.Segments)
		}
	}
}
