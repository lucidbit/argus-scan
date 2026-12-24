package hunt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lucidbit/argus-scan/internal/logs"
	"github.com/lucidbit/argus-scan/internal/triage"
)

func TestSpilledEndpoints(t *testing.T) {
	run := func(limit int) []Endpoint {
		t.Helper()
		g := groups{limit: limit, ctx: context.Background()}
		defer func() {
			if err := g.close(); err != nil {
				t.Fatal(err)
			}
			if g.dir != "" {
				if _, err := os.Stat(g.dir); !os.IsNotExist(err) {
					t.Fatal("temporary files remain")
				}
			}
		}()
		var result Result
		for i := 0; i < 108; i++ {
			host := "example.test"
			if i%2 == 0 {
				host = "example2.test"
			}
			row := &logs.Request{Time: time.Unix(int64(108-i), 0).UTC(), IP: fmt.Sprintf("192.0.2.%d", i/36), Method: "GET", Host: host, Path: strings.Repeat("x", 300) + fmt.Sprint(i%5), Line: i + 1, FileNumber: 1}
			rec := record(row)
			rec.Review = []string{"blocked", "edge_only", "catch_all"}[i%3]
			if err := g.add(row, rec); err != nil {
				t.Fatal(err)
			}
			result.Counts.Leads++
		}
		if err := g.finish(context.Background(), &result); err != nil {
			t.Fatal(err)
		}
		if result.EndpointCount != 10 || len(result.Endpoints) != 10 {
			t.Fatal(result.EndpointCount)
		}
		var got []Endpoint
		err := g.each(func(e *Endpoint) error {
			if e.Clients != 3 || len(e.Examples) != 3 || len(e.Outcomes) != 3 || e.Examples[0].Review != "edge_only" || !e.Examples[0].Truncated {
				t.Fatal(e)
			}
			got = append(got, *e)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	a, b := run(1<<25), run(1)
	if !reflect.DeepEqual(a, b) {
		t.Fatal("run size changed endpoint results")
	}
}

func TestRunFailures(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	g := groups{limit: 1, ctx: ctx}
	defer g.close()
	row := &logs.Request{FileNumber: 1, Line: 1, IP: "192.0.2.1"}
	if err := g.add(row, record(row)); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := g.add(row, record(row)); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	g.ctx = context.Background()
	g.diskBytes = 64 << 30
	if err := g.add(row, record(row)); err == nil {
		t.Fatal("exhausted disk budget")
	}
}

func TestMembershipAndAccounting(t *testing.T) {
	ctx := context.Background()
	var c Catalog
	if _, err := c.Local("../../docs/design/rule-packs/example/rules", false); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	h, err := New(ctx, &c, "test", &out, false)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	native := []triage.RequestHit{{ID: "KEYWORD", Level: "medium"}}
	row := logs.Request{FileNumber: 1, Line: 1, IP: "192.0.2.1", Method: "GET", Path: "/internal/export", Query: "all=1", Host: "reports.example.test", Status: 200, Size: 4, Point: "origin"}
	if err := h.Observe(&row, nil); err != nil {
		t.Fatal(err)
	}
	row.Line++
	row.Size = 1 << 21
	if err := h.Observe(&row, native); err != nil {
		t.Fatal(err)
	}
	row.Line++
	row.Path = "/other"
	if err := h.Observe(&row, native); err != nil {
		t.Fatal(err)
	}
	if err := h.Finish(ctx, logs.Stats{Requests: 3, Observations: 3}, 0, 0, 0, false, nil); err != nil {
		t.Fatal(err)
	}
	if x := h.Counts; x.OptionalOnly != 1 || x.Overlap != 1 || x.NativeOnly != 1 || x.Hits != 5 || x.Leads != 2 || x.LeadHits != 3 || x.Matching != 3 {
		t.Fatal(x)
	}
	if strings.Count(out.String(), "\n") != 4 {
		t.Fatal(out.String())
	}
}

func TestShareSkipsPrivateEvidence(t *testing.T) {
	ctx := context.Background()
	var c Catalog
	if _, err := c.Local("../../docs/design/rule-packs/example/rules", false); err != nil {
		t.Fatal(err)
	}
	run := func(countsOnly bool) *Review {
		t.Helper()
		h, err := New(ctx, &c, "test", nil, false)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { h.Close() })
		h.CountsOnly = countsOnly
		h.groups.limit = 1
		row := logs.Request{FileNumber: 1, Line: 1, IP: "192.0.2.1", Method: "GET", Path: "/internal/export", Query: "all=1", Host: "reports.example.test", Size: 1 << 21, Status: 200, Point: "origin"}
		native := []triage.RequestHit{{ID: "KEYWORD"}, {ID: "KEYWORD"}}
		for i := 0; i < 3; i++ {
			row.Line = i + 1
			if i == 2 {
				row.Path = "/other"
			}
			if err := h.Observe(&row, native[:min(2*i, 2)]); err != nil {
				t.Fatal(err)
			}
		}
		if err := h.Finish(ctx, logs.Stats{Requests: 3, Observations: 3}, 0, 0, 0, false, nil); err != nil {
			t.Fatal(err)
		}
		return h
	}
	private, share := run(false), run(true)
	if private.Counts.Hits != 6 || private.Counts != share.Counts || !reflect.DeepEqual(private.Coverage, share.Coverage) || share.Partial != private.Partial {
		t.Fatal(private.Counts, share.Counts)
	}
	if private.groups.dir == "" || private.EndpointCount != 1 || share.groups.dir != "" || share.groups.entries != nil || len(share.Endpoints) != 0 {
		t.Fatal("unexpected retention of shared evidence or missing private spill")
	}
}

func TestQueryLimitCountsDistinctKeys(t *testing.T) {
	var q strings.Builder
	for i := 0; i < 4096; i++ {
		fmt.Fprintf(&q, "k%d=1&", i)
	}
	for _, extra := range []string{"k0=2", "extra=2"} {
		v := newView(&logs.Request{Query: q.String() + extra})
		v.parseQuery()
		if v.limited != (extra == "extra=2") || v.invalid != v.limited || (!v.limited && !v.params["k0"].ambiguous) {
			t.Fatalf("wrong limit or duplicate handling for %s", extra)
		}
	}
}

func TestProxyStatusIsUpstreamOnly(t *testing.T) {
	v := newView(&logs.Request{Point: "reverse-proxy", OriginStatus: 200, Status: 200, Size: 100})
	if v.upstream != 200 || v.originCode != -1 || v.originSize != -1 || v.outcome() != "upstream_reported" {
		t.Fatal(v)
	}
}

func TestExplicitProxyAction(t *testing.T) {
	var p logs.Parser
	const row = `{"time":"2026-12-15T09:14:02Z","ip":"192.0.2.2","method":"GET","url":"/reports","status":403,"bytes":21,"observation_point":"reverse-proxy"%s}`
	for _, tc := range []struct {
		extra, outcome  string
		block, upstream verdict
	}{
		{"", "unresolved", unknown, unknown},
		{`,"edge_action":"block"`, "blocked", match, unknown},
		{`,"waf_action":"deny","origin_status":200`, "conflict", match, unknown},
		{`,"edge_action":"allow","origin_status":200`, "upstream_reported", miss, match},
		{`,"edge_action":"challenge"`, "unresolved", miss, unknown},
	} {
		r, kind := p.Parse(fmt.Sprintf(row, tc.extra))
		v := newView(&r)
		block := expr{field: action, text: "block"}
		up := expr{field: upstreamStatus, min: 200, max: 200}
		if kind != "json" || v.outcome() != tc.outcome || block.compare(&v) != tc.block || up.compare(&v) != tc.upstream || v.edgeCode != -1 || v.edgeSize != -1 || v.originCode != -1 || v.originSize != -1 {
			t.Errorf("%s: %s, got %s, block %v upstream %v", tc.extra, kind, v.outcome(), block.compare(&v), up.compare(&v))
		}
	}
}

func TestResponseBinding(t *testing.T) {
	var c Catalog
	if _, err := c.Local("../../docs/design/rule-packs/example/rules/export-large.json", true); err != nil {
		t.Fatal(err)
	}
	code, size := 200, int64(2<<20)
	row := logs.Request{Method: "GET", Path: "/internal/export", Host: "reports.example.test", Status: -1, Size: size, Point: "origin", Edge: &logs.EdgeObservation{OriginStatus: code, Status: &code}}
	row.Edge.Size = &size
	check := func(want verdict, outcome string) {
		t.Helper()
		v := newView(&row)
		if got := c.Rules[0].root.eval(&v, nil); got.value != want || v.outcome() != outcome {
			t.Fatal(got, v.outcome())
		}
	}
	check(unknown, "upstream_reported")
	row.Status = 100
	check(unknown, "upstream_reported")
	row.Status = 200
	row.Size = -1
	check(unknown, "origin_recorded")
	row.Size = 0
	check(miss, "origin_recorded")
	row.Size = size
	check(match, "origin_recorded")
	row.Edge.OriginStatus = 403
	check(unknown, "conflict")
	row.Edge = nil
	row.Point = "edge"
	check(unknown, "edge_only")
	row.EdgeAction = "block"
	check(unknown, "blocked")
	row.EdgeAction = ""
	row.CatchAll = true
	check(unknown, "catch_all")
	row.CatchAll = false
	row.Point = ""
	check(unknown, "unresolved")
}

func TestTruthAndScope(t *testing.T) {
	for a := miss; a <= unknown; a++ {
		for b := miss; b <= unknown; b++ {
			r := logs.Request{Method: []string{"POST", "GET", ""}[a], Agent: []string{"browser", "client", "-"}[b]}
			v := newView(&r)
			left, right := &expr{op: "equals", field: method, text: "GET"}, &expr{op: "equals", field: agent, text: "client"}
			for _, op := range []string{"any", "all", "not"} {
				e := &expr{op: op, nodes: []*expr{left, right}}
				want := unknown
				switch op {
				case "not":
					if a != unknown {
						want = 1 - a
					}
				case "any":
					if a == match || b == match {
						want = match
					} else if a == miss && b == miss {
						want = miss
					}
				case "all":
					if a == miss || b == miss {
						want = miss
					} else if a == match && b == match {
						want = match
					}
				}
				var steps []Step
				got := e.eval(&v, nil)
				slow := e.eval(&v, &steps)
				if got.value != want || got.value != slow.value || got.outside != slow.outside || got.missing != slow.missing {
					t.Fatal(op, a, b, got, slow)
				}
			}
		}
	}
}

func TestEqualMatchCountCanHideDifferentRequests(t *testing.T) {
	var a, b Catalog
	if err := a.add([]File{{"draft.json", Starter}}, Source{Ref: "local"}); err != nil {
		t.Fatal(err)
	}
	rule := strings.NewReplacer(`"revision": 1`, `"revision": 2`, "all=1", "all=2", "all=%31", "all=%32", `"equals":"1"`, `"equals":"2"`).Replace(string(Starter))
	if err := b.add([]File{{"draft.json", []byte(rule)}}, Source{Ref: "local"}); err != nil {
		t.Fatal(err)
	}
	r, err := New(context.Background(), &b, "test", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := r.Compare(&a); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 2; i++ {
		if err := r.Observe(&logs.Request{FileNumber: 1, Line: i, Host: "reports.example.test", Method: "GET", Path: "/internal/export", Query: fmt.Sprintf("all=%d", i)}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if d := r.Diff; d.Gained != 1 || d.Lost != 1 || d.MatchedBefore != 1 || r.Counts.Leads != 1 || d.Changes[0].Transitions["match_to_miss"] != 1 || d.Changes[0].Transitions["miss_to_match"] != 1 {
		t.Fatal(d)
	}
}
