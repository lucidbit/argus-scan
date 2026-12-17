package logs

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestProviderIDsAndPreciseTimes(t *testing.T) {
	var p Parser
	for _, tc := range []struct {
		line, point, kind, value, action string
		nanos                            int
	}{
		{`{"EdgeStartTimestamp":1796112000000000001,"ClientIP":"192.0.2.1","ClientRequestHost":"app.test","ClientRequestMethod":"GET","ClientRequestURI":"/","EdgeResponseStatus":403,"OriginResponseStatus":0,"RayID":"abcdef","SecurityAction":"block"}`, "edge", "ray", "abcdef", "block", 1},
		{`{"ts":1796112000.000000009,"ip":"192.0.2.1","host":"app.test","method":"GET","path":"/","http_cf_ray":"abcdef-LAX","observation_point":"origin","status":200}`, "origin", "ray", "abcdef", "", 9},
		{`http 2026-12-01T08:00:00Z app/name/123 192.0.2.1:50001 192.0.2.21:443 -1 0.006 -1 502 500 174 1451 "GET https://one.test/api HTTP/1.1" "Test" - - group "Root=abc;Self=xyz"`, "alb", "trace", "abc", "", 0},
	} {
		r, f := p.Parse(tc.line)
		if f == "" || r.Point != tc.point || r.IDKind != tc.kind || r.RequestID != tc.value || r.EdgeAction != tc.action || r.Time.Nanosecond() != tc.nanos {
			t.Fatalf("mapping %+v", r)
		}
	}
	for _, bad := range []string{`"ip":"192.0.2.2"`, `"origin_status":900`, `"args":"wrong"`, `"observation_point":"origin","origin_status":200,"status":403`, `"request.ip":"192.0.2.1"`} {
		if _, f := p.Parse(`{"ts":1234,"ip":"192.0.2.1","method":"GET","path":"/?a=1",` + bad + "}"); f != "" {
			t.Error("ambiguous layout accepted", bad)
		}
	}
}

func TestForwardedTrustBoundary(t *testing.T) {
	sel := Selection{Trusted: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	for _, tc := range []struct {
		ip, chain, want string
		valid           bool
	}{
		{"192.0.2.1", "192.0.2.2", "192.0.2.1", true},
		{"10.0.0.1", "192.0.2.1, unknown, 10.0.0.2", "10.0.0.1", false},
		{"10.0.0.1", "192.0.2.1, 2001:db8::a, 10.0.0.2", "2001:db8::a", true},
		{"10.0.0.1", "10.0.0.2", "10.0.0.1", false},
		{"10.0.0.1", "10.0.0.2,", "10.0.0.1", false},
	} {
		r := Request{IP: tc.ip, Forwarded: tc.chain}
		if sel.resolve(&r) != tc.valid || r.IP != tc.want || r.ObservedPeer() != tc.ip {
			t.Fatal(tc)
		}
	}
}

func TestCanonicalClientPreservesCombinedPeer(t *testing.T) {
	const peer = "2001:0DB8:0:0:0:0:0:a"
	input := peer + ` - - [10/Dec/2026:09:00:00 +0000] "GET /news HTTP/1.1" 200 128 "-" "Reader"`
	stats, err := Read(context.Background(), []Input{{Path: "-"}}, strings.NewReader(input), nil, func(r Request) error {
		if r.IP != "2001:db8::a" || r.ObservedPeer() != peer {
			t.Fatal(r)
		}
		return nil
	})
	if err != nil || stats.Requests != 1 || stats.Derived != 0 {
		t.Fatal(stats, err)
	}
}

func TestProxyUsesOnlyExplicitApplicationHost(t *testing.T) {
	line := func(target string) string {
		return fmt.Sprintf(`http 2026-12-01T08:00:00Z proxy 192.0.2.1:50001 192.0.2.21:443 0.001 0.006 0.001 200 200 174 1451 "GET %s HTTP/1.1" "Example" - - group "Root=trace;Self=xyz"`+"\n", target)
	}
	input := line("https://One.TEST/news") + line("http://two.test:8080/news") + line("/news") + line("//relative.test/news")
	for _, host := range []string{"", "one.test", "two.test:8080"} {
		sel := Selection{Format: "nginx-proxy"}
		if host != "" {
			sel.Apps = []string{host}
		}
		var seen []string
		stats, err := ReadSelected(context.Background(), []Input{{Path: "-"}}, strings.NewReader(input), nil, sel, func(r Request) error {
			if r.Point != "reverse-proxy" || r.IDKind != "" || r.RequestID != "" || r.Origin() != 200 {
				t.Fatalf("wrong provider semantics %+v", r)
			}
			seen = append(seen, r.Host)
			return nil
		})
		if err != nil || stats.Skipped != 0 || stats.Incomplete() {
			t.Fatalf("selection %q: %v, %+v", host, err, stats)
		}
		if host == "" {
			if strings.Join(seen, ",") != "one.test,two.test:8080,," || stats.MissingHost != 2 {
				t.Fatal(seen)
			}
		} else if len(seen) != 1 || seen[0] != host || stats.Excluded != 3 {
			t.Fatal(host, seen)
		}
	}
}

func TestInformationalStatusIsNotAnOutcome(t *testing.T) {
	for _, point := range []string{"origin", "edge"} {
		r := Request{Time: time.Unix(1234, 0).UTC(), Point: point, Status: 103, OriginStatus: 103, IP: "192.0.2.1", Agent: "Reader", Method: "GET", Path: "/"}
		s := Stats{Requests: 1}
		c := calendar{}
		c.observe(&r, &s)
		c.finish(&s, Selection{}, maxDays)
		if !s.Incomplete() || s.MissingOutcome != 1 || s.OriginKnown != 0 || s.Days[0].MissingOutcome != 1 || r.Origin() != 0 {
			t.Fatal(s)
		}
	}
}

func TestCoverageLimitsAcrossScopes(t *testing.T) {
	// Sparse scopes can exceed the budget when expanded over a long window.
	start := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	end := start.Add(maxDays * 24 * time.Hour)
	var c calendars
	s := Stats{}
	for i := 0; i < maxScopeDays/maxDays+1; i++ {
		host := fmt.Sprintf("app%d.test", i)
		r := Request{Scope: host, Host: host, Time: start, IP: "192.0.2.1", Agent: "Reader", Method: "GET", Path: "/", Status: 200}
		c.observe(&r, &s, false)
		s.Requests++
	}
	c.finish(&s, Selection{Since: &start, Until: &end})
	if !s.Limited || !s.Incomplete() || len(s.Days) != maxDays || len(s.ScopeIssues) > maxScopeDays {
		t.Fatalf("limited %t, days %d, issues %d", s.Limited, len(s.Days), len(s.ScopeIssues))
	}
}

func TestCoverageBoundaries(t *testing.T) {
	for _, tc := range []struct {
		noClient, skipped int
		grade             string
	}{
		{0, 0, "adequate"}, {1, 0, "adequate"}, {2, 0, "partial"}, {0, 2, "partial"}, {0, 5, "partial"}, {0, 6, "insufficient"},
	} {
		in := strings.Repeat(sample+"\n", 20-tc.noClient) + strings.Repeat(strings.Split(sample, "512")[0]+"512\n", tc.noClient) + strings.Repeat("bad\n", tc.skipped)
		s, err := Read(context.Background(), []Input{{Path: "-"}}, strings.NewReader(in), nil, func(Request) error { return nil })
		if err != nil || len(s.Days) != 1 || s.Days[0].Grade != tc.grade {
			t.Fatalf("%+v got %+v", tc, s.Days)
		}
	}
	for _, ns := range []int{0, 1} {
		c := calendar{}
		s := Stats{Requests: 2}
		early := time.Date(2026, 1, 2, 23, 5, 0, 0, time.UTC)
		for _, stamp := range []time.Time{early.Add(time.Hour + time.Duration(ns)), early} {
			c.observe(&Request{Time: stamp, Method: "GET", Path: "/", Status: 200, Agent: "Client"}, &s)
		}
		c.finish(&s, Selection{}, maxDays)
		if len(s.Days) != 2 || s.Days[0].Gap != (ns == 1) || s.Days[1].Gap != (ns == 1) {
			t.Error(fmt.Sprint(s.Days))
		}
	}
}

func TestOriginStatusMapping(t *testing.T) {
	const event = `{"ts":1234,"ip":"192.0.2.2","method":"GET","path":"/","observation_point":"origin",`
	var p Parser
	for _, tc := range []struct {
		fields string
		want   int
		valid  bool
	}{
		{`"http.response.status_code":302`, 302, true},
		{`"sc-status":403,"origin_status":403`, 403, true},
		{`"status_code":0,"origin_status":403`, 403, true},
		{`"status":200,"origin_status":0`, 200, true},
		{`"status":0`, -1, true},
		{`"status":200,"sc-status":500`, 0, false},
		{`"http.response.status_code":200,"origin_status":404`, 0, false},
		{`"DownstreamStatus":200`, 0, false},
		{`"user_agent":"Reader"`, -1, true},
	} {
		got, f := p.Parse(event + tc.fields + "}")
		if (f == "json") != tc.valid || tc.valid && got.Status != tc.want {
			t.Errorf("fields %q, status %d format %q", tc.fields, got.Status, f)
		}
	}
	r := Request{Point: "origin", Status: -1, Edge: &EdgeObservation{OriginStatus: 204}}
	if r.Origin() != 204 || r.Status != -1 {
		t.Fatal("explicit upstream outcome lost or relabeled")
	}
	r.Edge.OriginStatus = 0
	status := 200
	r.Edge.Status = &status
	if r.Origin() != 0 {
		t.Fatal("an edge status cannot establish an origin response")
	}
}

func TestDistinctStatusSources(t *testing.T) {
	var p Parser
	const row = `{"ts":1234,"ip":"192.0.2.10","method":"GET","path":"/","observation_point":"edge",`
	for _, tail := range []string{`"status":200,"edge_status":404`, `"origin_status":200,"application_status":404`} {
		if _, format := p.Parse(row + tail + "}"); format != "" {
			t.Fatal("contradictory status aliases accepted")
		}
	}
	r, format := p.Parse(row + `"edge_status":403,"status":403,"origin_status":200}`)
	if format != "json" || r.ResponseStatus() != 403 || r.Origin() != 200 {
		t.Fatal(r)
	}
}

func TestJSONActionMapping(t *testing.T) {
	const prefix = `{"ts":1234,"ip":"192.0.2.4","method":"POST","path":"/login","status":403,`
	for _, tc := range []struct{ fields, format, point, action string }{
		{`"waf_action":"blocked"`, "json", "waf", "block"},
		{`"waf_action":"pass"`, "json", "waf", "allow"},
		{`"observation_point":"waf","waf_action":"-"`, "json", "waf", ""},
		{`"observation_point":"cdn","waf_action":"challenge"`, "json", "cdn", "challenge"},
		{`"SecurityAction":"deny","WAFAction":"block"`, "json", "edge", "block"},
		{`"SecurityAction":"allow","WAFAction":"block"`, "", "", ""},
		{`"waf_action":"block","edge_action":"pass"`, "", "", ""},
		{`"waf_action":"block","edge_action":"deny"`, "", "", ""},
		{`"waf_action":"block","observation_point":"origin"`, "", "", ""},
	} {
		var p Parser
		got, format := p.Parse(prefix + tc.fields + "}")
		if format != tc.format || got.Point != tc.point || got.EdgeAction != tc.action || got.Origin() != 0 {
			t.Errorf("fields %s got %+v format %q", tc.fields, got, format)
		}
	}
}

func TestPipeActionMapping(t *testing.T) {
	for _, tc := range []struct{ key, value, point, expect string }{
		{"waf_action", "block", "waf", "block"},
		{"waf_action", "pass", "waf", "allow"},
		{"edge_action", "challenge", "edge", "challenge"},
		{"waf_action", "-", "waf", ""},
		{"waf_action|edge_action", "block|allow", "", ""},
	} {
		var p Parser
		p.Parse("time|client_ip|method|url|status|bytes|user_agent|" + tc.key + "|session")
		r, f := p.Parse("2026-12-07T10:00:00Z|192.0.2.20|GET|/ok|200|30|Test|" + tc.value + "|opaque")
		if (f == "pipe") != (tc.point != "") || r.Point != tc.point || r.EdgeAction != tc.expect || r.RequestID != "" || r.Origin() != 0 {
			t.Errorf("mapping %q got %+v format %q", tc.key, r, f)
		}
	}
}
