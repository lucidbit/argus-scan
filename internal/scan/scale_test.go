package scan

import (
	"context"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/lucidbit/argus-scan/internal/logs"
)

func TestBoundedSingleAddressAndMerge(t *testing.T) {
	root := temporaryRoot(t)
	var input strings.Builder
	for i := 159; i >= 0; i-- {
		input.WriteString(line(10, i%50, fmt.Sprintf("/page/%d", i), "-"))
	}
	read := func(l limits) *Result {
		t.Helper()
		out, err := runScan(context.Background(), []logs.Input{{Path: "-"}}, strings.NewReader(input.String()), nil, l)
		if err != nil {
			t.Fatal(err)
		}
		assertEmpty(t, root)
		return out
	}
	want := read(defaults)
	l := defaults
	l.run = 1
	l.fanIn = 4
	if got := read(l); !reflect.DeepEqual(got, want) {
		t.Fatal("multi-pass merge changed decisions or line references")
	}
	l.visit = 1800
	got := read(l)
	if got.Segments < 20 || got.Visits != 1 || got.OtherVisits != 1 || got.OtherRequests != 160 || !reflect.DeepEqual(got.Review, want.Review) {
		t.Fatalf("lost state across segments, %d extra segments", got.Segments)
	}
}

func TestOmittedFrameworkResultsRemainVisible(t *testing.T) {
	l := defaults
	l.retained = 1
	files, err := logs.Expand([]string{fixture})
	if err != nil {
		t.Fatal(err)
	}
	result, err := runScan(context.Background(), files, nil, nil, l)
	if err != nil || result.Omitted < 11 || result.Review.Total == 0 || result.Stats.Requests != 1013 || len(result.Flagged) != 0 {
		t.Fatalf("omission or review missing %v", err)
	}
	if result.Review.Incidents[0].Association != "suspected-artex-attack" {
		t.Fatal("expanded evidence budget affected finding attribution")
	}
}

func TestPartialVisitCannotAttributeWholeIncident(t *testing.T) {
	input := strings.Repeat(line(10, 0, "/.env", "ARTEX-Assessment/1"), 6)
	l := defaults
	l.visit = 1800 // Two segments, each sufficient for a verdict on its own.
	r, err := runScan(context.Background(), []logs.Input{{Path: "-"}}, strings.NewReader(input), nil, l)
	if err != nil || r.Segments != 1 || len(r.Flagged) != 2 || len(r.Review.Incidents) != 1 {
		t.Fatal("unexpected segmented assessment", err)
	}
	if v := r.Review.Incidents[0]; v.Association != "unattributed" || v.Matched != 6 {
		t.Fatal(v)
	}
}

func TestARTEXStrongestEvidenceAcrossSegments(t *testing.T) {
	input := line(10, 0, "/", "Artex-Sync/1.0") +
		line(10, 1, "/.env", "norma/0.4") +
		line(10, 2, "/", "artex-enrich/1") +
		line(10, 4, "/", "ARTEX-Assessment/4") +
		line(10, 3, "/", "ARTEX-Assessment/3 (engagement=example)") +
		line(10, 3, "/", "ARTEX-Assessment/5") +
		line(12, 0, "/", "norma/0.4")
	var original *Result
	for _, split := range []bool{false, true} {
		l := defaults
		if split {
			l.run, l.visit, l.fanIn = 1, 900, 2
		}
		r, err := analyze(context.Background(), []logs.Input{{Path: "-"}}, strings.NewReader(input), nil, l, Options{})
		if err != nil || r.Visits != 2 || len(r.Review.Incidents) != 1 || (r.Segments > 0) != split {
			t.Fatal("unexpected visit or segment count", err, r)
		}
		if split && !reflect.DeepEqual(original.Review, r.Review) {
			t.Fatal("sorting or segmentation changed the review")
		}
		original = r
		n := 0
		for _, check := range r.Review.Incidents[0].Checks {
			if check.ID == "ARTEX-UA" {
				n++
				if check.Evidence.Line != 5 || check.Evidence.UserAgent != "ARTEX-Assessment/3" {
					t.Fatal("expected earliest explicit label", check)
				}
			}
		}
		if n != 1 {
			t.Fatal("expected one ARTEX marker per visit", n)
		}
	}
}

func TestCompactionFailureAndCancellation(t *testing.T) {
	root := temporaryRoot(t)
	for _, mode := range []string{"space", "cancel", "damaged"} {
		ctx, cancel := context.WithCancel(context.Background())
		s := sorter{limits: defaults}
		s.limits.run = 1
		s.limits.fanIn = 2
		for i := 0; i < 5; i++ {
			if err := s.add(logs.Request{IP: "192.0.2.1", Line: i + 1, InputOrder: i + 1}); err != nil {
				t.Fatal(err)
			}
		}
		switch mode {
		case "space":
			s.limits.disk = 0
		case "cancel":
			cancel()
		case "damaged":
			if err := os.Truncate(s.paths[0], 4); err != nil {
				t.Fatal(err)
			}
		}
		err := s.sorted(ctx, func(logs.Request) error { return nil })
		cancel()
		if err == nil {
			t.Fatal(mode, "unexpected clean report")
		}
		if err := s.cleanup(); err != nil {
			t.Fatal(err)
		}
		assertEmpty(t, root)
	}
}

func TestHostAndFileSeparation(t *testing.T) {
	r1 := line(10, 0, "/.env", "norma/0.4")
	r2 := line(10, 1, "/.env", "-") + line(10, 2, "/.env", "-")
	for _, tc := range []struct {
		name            string
		separate        bool
		first, second   string
		flagged, visits int
	}{
		{"rotations", false, r1, r2, 1, 1},
		{"explicit separation", true, r1, r2, 0, 2},
		{"vhosts", false, "one.test " + r1, "two.test " + strings.ReplaceAll(strings.TrimSuffix(r2, "\n"), "\n", "\ntwo.test ") + "\n", 0, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			temp := t.TempDir()
			for i, data := range []string{tc.first, tc.second} {
				if err := os.WriteFile(fmt.Sprintf("%s/%d.log", temp, i), []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			files, err := logs.Expand([]string{temp})
			if err != nil {
				t.Fatal(err)
			}
			result, err := WithOptions(context.Background(), files, nil, nil, Options{ExperimentalAI: true, SeparateFiles: tc.separate})
			if err != nil || len(result.Flagged) != tc.flagged || result.Visits != tc.visits || result.Addresses != 1 {
				t.Fatalf("wrong grouping %v", err)
			}
		})
	}
}

func TestUniqueAddressesAcrossScopesAndDiskRuns(t *testing.T) {
	var input strings.Builder
	for _, host := range []string{"a.test", "b.test"} {
		for _, ip := range []string{"2001:db8::a", "2001:0db8:0:0:0:0:0:a", "::ffff:192.0.2.1", "192.0.2.1"} {
			fmt.Fprintf(&input, `%s %s - - [10/Dec/2026:09:00:00 +0000] "GET /news HTTP/1.1" 200 128 "-" "Reader"`+"\n", host, ip)
		}
	}
	for _, run := range []int{defaults.run, 1} {
		l := defaults
		l.run = run
		r, err := analyze(context.Background(), []logs.Input{{Path: "-"}}, strings.NewReader(input.String()), nil, l, Options{})
		if err != nil {
			t.Fatal(err)
		}
		if r.Addresses != 2 || r.OtherAddresses != 2 || r.Visits != 4 || r.OtherVisits != 4 || r.Stats.Requests != 8 {
			t.Fatalf("run size %d, got %d addresses and %d visits", run, r.Addresses, r.Visits)
		}
	}
}

func TestNoFalseClearOnPartialSource(t *testing.T) {
	got, err := Run(context.Background(), []logs.Input{{Path: "a", Err: io.ErrUnexpectedEOF}, {Path: "-"}}, strings.NewReader(line(10, 0, "/.env", "-")), nil)
	if err != nil || len(got.Stats.Errors) != 1 || got.Review.Total != 1 {
		t.Fatal(err)
	}
}
