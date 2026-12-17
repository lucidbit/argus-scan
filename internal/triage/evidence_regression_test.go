package triage

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lucidbit/argus-scan/internal/logs"
)

func TestForwardedDiversityCanRecover(t *testing.T) {
	for _, n := range []int{29, 30} {
		r := exercise(n, func(i int, r *row, _ *signal) {
			r.Path = "/"
			r.Forwarded = fmt.Sprintf("192.0.2.%d", max(1, i-5))
		})
		// Six repeated fields. 23/29 falls below 80%, 24/30 reaches it.
		hit := find(r, "XFF-ROTATION")
		if (hit.ID != "") != (n == 30) || n == 30 && hit.Evidence.Line != 30 {
			t.Fatal(hit)
		}
	}
	r := exercise(2049, func(i int, r *row, _ *signal) {
		r.Path = "/"
		r.Forwarded = fmt.Sprintf("2001:db8::%x", i/2+1)
	})
	if !slices.Contains(r.Limits, "forwarded header diversity") || find(r, "XFF-ROTATION").ID != "" {
		t.Fatal(r.Limits)
	}
}

func TestBatchPriorityRequiresConsistentEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*row, *signal)
	}{
		{"scheduled", nil},
		{"refusal", func(r *row, _ *signal) { r.Status = 403 }},
		{"upstream refusal", func(r *row, _ *signal) { r.OriginStatus = 403 }},
		{"edge challenge", func(r *row, _ *signal) { r.Edge = &logs.EdgeObservation{Action: "challenge"} }},
		{"different client", func(r *row, _ *signal) { r.Agent = "Other" }},
		{"different account", func(r *row, _ *signal) { r.User = "User" }},
		{"unresolved forwarding", func(r *row, _ *signal) { r.Forwarded = "192.0.2.5" }},
		{"changed timing", func(r *row, _ *signal) { r.Time = r.Time.Add(50 * time.Millisecond) }},
		{"coarse time", func(r *row, _ *signal) { r.Precision = "minute" }},
		{"query", func(r *row, _ *signal) { r.Query = "page=2" }},
		{"request pattern", func(_ *row, o *signal) { o.Kinds = []string{"sensitive-file"} }},
		{"marker", func(_ *row, o *signal) { o.Marker = true }},
		{"changed order", func(r *row, _ *signal) { r.IP = "192.0.2.2" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := New(NewBaseline(), Options{})
			for peer := 1; peer <= 3; peer++ {
				ip := fmt.Sprintf("192.0.2.%d", peer)
				for i := 0; i < 15; i++ {
					r, o := request(i), signal{}
					r.Host, r.Scope, r.Agent = "shop.test", "|shop.test", "Worker"
					r.IP = fmt.Sprintf("192.0.2.%d", 1+i%3)
					r.Path = fmt.Sprintf("/api/books/%d", 50+i)
					if i == 9 && tc.change != nil {
						tc.change(&r, &o)
					}
					if r.IP == ip {
						a.Add([]row{r}, []signal{o})
					}
				}
				a.FinishVisit()
			}
			review := a.Report()
			if review.RotationTotal != 1 {
				t.Fatal("expected one group", review.RotationTotal)
			}
			g := review.Rotations[0]
			if g.Severity != high || g.Requests != 15 || g.BatchPattern != (tc.change == nil) {
				t.Fatal(g)
			}
			if tc.change == nil {
				if g.Priority != medium || g.Responses["2xx"] != 15 || !strings.Contains(g.Reason, "scheduled batch job") {
					t.Fatal(g)
				}
			} else if g.Priority != high || g.Reason != g.SeverityReason {
				t.Fatal(g)
			}
		})
	}
}

func TestRangePartitionAndTimeBounds(t *testing.T) {
	newGroup := func(numbers []int, offset time.Duration) []Rotation {
		var c collector
		for i, n := range numbers {
			r := request(i)
			r.IP = fmt.Sprintf("192.0.2.%d", n%3+1)
			r.Time = base.Add(time.Duration(i) * time.Second)
			if i == len(numbers)-1 {
				r.Time = r.Time.Add(offset)
			}
			c.add(&r, "DISTRIBUTED-ENUM", "/api/books", uint64(n), false)
		}
		return c.groups()
	}
	var seq, both, noise []int
	for i := 0; i < 12; i++ {
		seq = append(seq, i)
		both = append(both, i, 3000+i)
		if i == 5 {
			noise = append(noise, 8000, 8001)
		}
		noise = append(noise, i)
	}
	if got := newGroup(both, 0); len(got) != 2 || got[0].Requests != 12 || got[1].Requests != 12 {
		t.Fatal("independent object ranges shared an interval", got)
	}
	if got := newGroup(noise, 0); len(got) != 1 || got[0].Requests != 12 || got[0].Last != base.Add(13*time.Second) {
		t.Fatal("unrelated traffic contaminated the evidence", got)
	}
	if got := newGroup(seq, 589*time.Second); len(got) != 1 {
		t.Fatal("ten minutes is inclusive")
	}
	if got := newGroup(seq, 589*time.Second+time.Nanosecond); len(got) != 0 {
		t.Fatal("oversized interval")
	}
	// 12 distinct IDs in 15 possible positions qualifies. 16 is too wide.
	seq[11] = 14
	if got := newGroup(seq, 0); len(got) != 1 {
		t.Fatal("80 percent density rejected")
	}
	seq[11] = 15
	if got := newGroup(seq, 0); len(got) != 0 {
		t.Fatal("sparse range qualified")
	}
}

func TestScriptBodyCitesOnlyARealBody(t *testing.T) {
	for _, tc := range []struct {
		method string
		status int
		size   int64
	}{{"HEAD", 200, 42}, {"GET", 204, 42}, {"GET", 205, 42}, {"GET", 200, 0}, {"GET", 200, -1}} {
		r := exercise(2, func(i int, r *row, _ *signal) {
			r.Path = "/uploads/sample12.php"
			if i == 0 {
				r.Method, r.Status, r.Size = tc.method, tc.status, tc.size
			}
		})
		if c := find(r, "ATTACKER-ONLY"); c.Evidence.Line != 2 {
			t.Fatalf("%+v cited line %d", tc, c.Evidence.Line)
		}
	}
}

func TestSharedScriptCitesTheQualifyingResponse(t *testing.T) {
	a := New(NewBaseline(), Options{})
	for _, i := range []int{0, 2, 1} {
		r := request(i)
		r.Path = "/uploads/sample12.php"
		if i < 2 {
			r.Status = 404
		}
		if i == 1 {
			r.IP = "192.0.2.2"
		}
		a.Add([]row{r}, []signal{{}})
		if i == 2 {
			a.FinishVisit()
		}
	}
	g := a.Report().Rotations
	if len(g) != 1 || g[0].Rule != "SHARED-SCRIPT" || len(g[0].Evidence) != 2 ||
		!slices.ContainsFunc(g[0].Evidence, func(e Record) bool { return e.Line == 3 && e.Status != nil && *e.Status == 200 }) {
		t.Fatal(g)
	}
}

func TestInterleavedRefusalsAfterBusyClient(t *testing.T) {
	a := New(NewBaseline(), Options{})
	for peer := 0; peer < 3; peer++ {
		add := func(i int) {
			r := request(i)
			r.IP = fmt.Sprintf("192.0.2.%d", peer+1)
			r.Path, r.Method, r.Agent, r.Status = "/login", "POST", "Reader", 401
			a.Add([]row{r}, []signal{{}})
		}
		if peer == 0 {
			for i := 0; i < 12; i++ {
				add(i)
			}
		}
		for i := peer; i < 12; i += 3 {
			add(i + 12)
		}
		a.FinishVisit()
	}
	g := a.Report().Rotations
	if len(g) != 1 || g[0].Rule != "DISTRIBUTED-AUTH" || len(g[0].Addresses) != 3 || g[0].Requests != 22 {
		t.Fatal(g)
	}
}
