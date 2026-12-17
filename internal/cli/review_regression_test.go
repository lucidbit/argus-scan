package cli

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lucidbit/argus-scan/internal/logs"
	"github.com/lucidbit/argus-scan/internal/scan"
	"github.com/lucidbit/argus-scan/internal/triage"
)

type reviewResult struct {
	Read struct {
		logs.Stats
		Partial     bool
		Correlation scan.Correlation
	}
	Triage triage.Report
}

func reviewJSON(t *testing.T, input string, expected int, args ...string) reviewResult {
	t.Helper()
	code, out, diag := invoke(input, append([]string{"--json", "-"}, args...)...)
	var got reviewResult
	if code != expected || diag != "" || json.Unmarshal([]byte(out), &got) != nil {
		t.Fatalf("exit %d, expected %d, diagnostics %q", code, expected, diag)
	}
	return got
}

func TestJoinedHeaderEvidence(t *testing.T) {
	const edge = `{"ts":1234,"ip":"192.0.2.9","host":"shop.test","path":"/","method":"GET","request_id":"first","observation_point":"edge","status":200,"user_agent":"Reader","referer":"https://shop.test/billing"}`
	const origin = `{"ts":1234,"ip":"192.0.2.9","host":"shop.test","path":"/","method":"GET","request_id":"first","observation_point":"origin","status":200,"user_agent":"Reader"}`
	other := filepath.Join(t.TempDir(), "second.json")
	for _, tc := range []struct {
		input, file, keyword string
		joined               int
	}{
		{edge, origin, "billing", 1},
		{origin, edge, "billing", 1},
		{edge, strings.Replace(origin, `"Reader"`, `"-"`, 1), "reader", 1},
		{edge, strings.Replace(origin, `"Reader"`, `"Reader","referer":"https://shop.test/other"`, 1), "billing", 0},
	} {
		if err := os.WriteFile(other, []byte(tc.file), 0600); err != nil {
			t.Fatal(err)
		}
		d := reviewJSON(t, tc.input, 2, other, "--keyword", tc.keyword)
		if d.Read.Observations != 2 || d.Read.Requests != 2-tc.joined || d.Read.Correlation.Joined != tc.joined ||
			d.Read.Correlation.Ambiguous != 1-tc.joined || d.Triage.Total != 1 || d.Triage.Incidents[0].Checks[0].ID != "KEYWORD" {
			t.Fatalf("header match or source identity lost, %+v", d.Read)
		}
		e := d.Triage.Incidents[0].Checks[0].Evidence
		if tc.joined == 1 && (e.Edge == nil || e.Edge.FileNumber == e.FileNumber || !e.Edge.SuppliedReferer || e.Edge.SuppliedAgent != (tc.keyword == "reader")) {
			t.Fatalf("wrong edge evidence %+v", e)
		}
	}
}

func TestLoginStatusAliasesAndRouteBoundaries(t *testing.T) {
	for _, route := range []string{"/login", "/auth/login", "/user/sign-in", "/wp-login.php", "/Sign_In.aspx", "/login.json", "/login/", "/session", "/auth/logout", "/auth/refresh", "/auth/keepalive", "/loginfo", "/loginMetrics", "/login/status", "/login/refresh", "/login/logo.png", "/login.css", "/session/refresh"} {
		for _, field := range []string{"status", "http.response.status_code", "sc-status"} {
			t.Run(route+"/"+field, func(t *testing.T) {
				var input strings.Builder
				for i, status := range []int{401, 401, 401, 200} {
					fmt.Fprintf(&input, `{"ts":%d,"ip":"192.0.2.9","path":%q,"method":"POST","observation_point":"origin",%q:%d,"user_agent":"Reader"}`+"\n", 1234+i, route, field, status)
				}
				want := 0
				switch route {
				case "/login", "/auth/login", "/user/sign-in", "/wp-login.php", "/Sign_In.aspx", "/login.json", "/login/", "/session":
					want = 2
				}
				d := reviewJSON(t, input.String(), want)
				if d.Read.Partial || d.Read.OriginKnown != 4 || d.Read.MissingStatus != 0 {
					t.Fatal(d.Read)
				}
				if want == 2 {
					v := d.Triage.Incidents[0]
					if v.Priority != "high" || v.Checks[0].ID != "LOGIN-AFTER-FAIL" || v.Checks[0].Before == nil || v.Checks[0].Before.Line != 3 || v.Checks[0].Evidence.Line != 4 {
						t.Fatal(v)
					}
				}
			})
		}
	}
}

func TestJoinedUpstreamStatuses(t *testing.T) {
	// Keep each physical status as logged. The upstream result can
	// support a transition, even when the edge returned a different code.
	const origin = `{"ts":%d,"ip":"192.0.2.9","host":"shop.test","path":"/login","method":"POST","request_id":"req%d","observation_point":"origin"}` + "\n"
	const edge = `{"ts":%d,"ip":"192.0.2.9","host":"shop.test","path":"/login","method":"POST","request_id":"req%d","observation_point":"edge","edge_status":%d,"origin_status":%d,"user_agent":"Test Reader","referer":"https://shop.test/billing"}` + "\n"
	for _, explicit := range []bool{false, true} {
		var app, proxy strings.Builder
		for i, code := range []int{401, 401, 401, 200} {
			downstream, upstream := code, 0
			if explicit {
				downstream, upstream = 202, code
			}
			fmt.Fprintf(&app, origin, 1234+i, i)
			fmt.Fprintf(&proxy, edge, 1234+i, i, downstream, upstream)
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "proxy.log")
		if err := os.WriteFile(path, []byte(proxy.String()), 0600); err != nil {
			t.Fatal(err)
		}
		if !explicit {
			d := reviewJSON(t, app.String(), 2, path)
			if !d.Read.Partial || d.Read.OriginKnown != 0 || d.Triage.Total != 1 || d.Read.Requests != 4 || d.Read.Correlation.Joined != 4 {
				t.Fatal("the edge's own status became an origin result")
			}
			v := d.Triage.Incidents[0]
			if v.Priority != "medium" || v.OriginResponses != 0 || v.Point != "edge" || v.Checks[0].ID != "LOGIN-AFTER-FAIL" ||
				v.Checks[0].Evidence.LinkedOrigin == nil || v.Checks[0].Evidence.LinkedOrigin.Status != nil {
				t.Fatal(v)
			}
			continue
		}
		d := reviewJSON(t, app.String(), 2, path)
		if !d.Read.Partial || d.Read.OriginKnown != 4 || d.Read.MissingStatus != 4 || d.Read.MissingAgent != 4 ||
			d.Read.Correlation.Joined != 4 || d.Read.Observations != 8 || d.Read.Requests != 4 || d.Triage.Total != 1 {
			t.Fatal(d.Read)
		}
		v := d.Triage.Incidents[0]
		if v.OriginResponses != 4 || v.Priority != "high" || v.PhaseEvidence == nil || v.PhaseEvidence.Line != 4 || len(v.Checks) != 1 {
			t.Fatal(v)
		}
		c := v.Checks[0]
		if c.ID != "LOGIN-AFTER-FAIL" || c.Before == nil || c.Before.Status != nil || c.Before.OriginStatus != 401 || c.Before.Outcome != "denied" ||
			c.Evidence.Status != nil || c.Evidence.OriginStatus != 200 || c.Evidence.Outcome != "2xx" || c.Evidence.Edge == nil ||
			c.Evidence.Edge.Status == nil || *c.Evidence.Edge.Status != 202 || !c.Evidence.Edge.SuppliedAgent || !c.Evidence.Edge.SuppliedReferer {
			t.Fatal(c)
		}
		dest := filepath.Join(dir, "report")
		code, _, diag := invoke(app.String(), "-", path, "--strict", "-o", dest)
		if code != 3 {
			t.Fatalf("expected partial coverage, got %d %s", code, diag)
		}
		data, err := os.ReadFile(filepath.Join(dest, "evidence.csv"))
		if err != nil {
			t.Fatal(err)
		}
		table, err := csv.NewReader(strings.NewReader(string(data))).ReadAll()
		if err != nil || len(table) != 4 {
			t.Fatalf("unexpected evidence table %d %v", len(table), err)
		}
		for _, row := range table[1:] {
			cells := map[string]string{}
			for i, key := range table[0] {
				cells[key] = row[i]
			}
			want := map[string]string{"3": "401", "4": "200"}[cells["line"]]
			if want == "" || cells["status"] != "" || cells["edge_status"] != "202" || cells["origin_status"] != want ||
				cells["joined_edge"] != "proxy.log:"+cells["line"] || cells["user_agent_from"] != cells["joined_edge"] || cells["referer_from"] != cells["joined_edge"] {
				t.Fatal(cells)
			}
		}
	}
}

func TestPipeEdgeActionWithAndWithoutHeader(t *testing.T) {
	var rows strings.Builder
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&rows, "2026-12-10T09:00:%02dZ|192.0.2.9|POST|/login|403|120|Reader|block|-\n", i)
	}
	for _, header := range []string{"", "time|client_ip|method|url|status|bytes|user_agent|waf_action|session\n"} {
		d := reviewJSON(t, header+rows.String(), 2, "--format", "pipe")
		v := d.Triage.Incidents[0]
		if d.Read.Partial || v.Blocked != 10 || v.Priority != "low" || v.Point != "waf" || !strings.Contains(v.PriorityReason, "blocked") {
			t.Fatal(v)
		}
	}
}

func TestJSONBlockedRotation(t *testing.T) {
	var rows strings.Builder
	for i := 0; i < 12; i++ {
		fmt.Fprintf(&rows, `{"ts":%d,"ip":"192.0.2.%d","host":"shop.test","path":"/api/orders/%d","method":"GET","status":403,"waf_action":"block","user_agent":"Reader"}`+"\n", 100+i, i%3+1, i+100)
	}
	d := reviewJSON(t, rows.String(), 2)
	if d.Read.Partial || d.Triage.RotationTotal != 1 {
		t.Fatal(d.Read, d.Triage)
	}
	g := d.Triage.Rotations[0]
	if g.Point != "waf" || g.Blocked != 12 || g.OriginResponses != 0 || g.Priority != "low" || g.Severity != "high" || !strings.Contains(g.Reason, "blocked") {
		t.Fatal(g)
	}
	unconfirmed := strings.ReplaceAll(rows.String(), `"waf_action":"block"`, `"observation_point":"waf"`)
	other := reviewJSON(t, unconfirmed, 2).Triage.Rotations[0]
	if other.Blocked != 0 || other.Priority != "high" {
		t.Fatal("a 403 alone cannot establish an edge block", other)
	}
}

func TestRotationWindowWithUnrelatedRequests(t *testing.T) {
	const row = `{"ts":%d,"ip":"192.0.2.%d","path":"/api/orders/%d","method":"GET","status":200,"user_agent":"Reader"}` + "\n"
	for _, tc := range []struct {
		prefix, suffix bool
		n, exit        int
	}{
		{false, false, 12, 2}, {true, false, 12, 2}, {false, true, 12, 2}, {true, true, 12, 2}, {true, true, 11, 0},
	} {
		var in strings.Builder
		if tc.prefix {
			fmt.Fprintf(&in, row, 100, 1, 5000)
		}
		for i := 0; i < tc.n; i++ {
			fmt.Fprintf(&in, row, 101+i, i%3+1, 20+i)
		}
		if tc.suffix {
			fmt.Fprintf(&in, row, 120, 1, 5500)
		}
		d := reviewJSON(t, in.String(), tc.exit)
		if d.Read.Partial || d.Triage.Total != 0 || (d.Triage.RotationTotal == 1) != (tc.exit == 2) {
			t.Fatal(d.Triage)
		}
		if tc.exit == 2 {
			g := d.Triage.Rotations[0]
			if g.Rule != "DISTRIBUTED-ENUM" || g.Requests != 12 || g.First.Unix() != 101 || g.Last.Unix() != 112 || len(g.Addresses) != 3 {
				t.Fatal(g)
			}
		}
	}
}
