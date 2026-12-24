package logs

import (
	"strings"
	"testing"
)

func TestSplitQueryFormats(t *testing.T) {
	var p Parser
	v1 := strings.Replace(appGateway, `"originalRequestUriWithArgs":"/api/items?page=2",`, "", 1)
	for _, tc := range []struct {
		row     string
		unknown bool
	}{{v1, true}, {appGateway, false}} {
		if r, kind := p.Parse(tc.row); kind != "azure-app-gateway" || r.QueryUnknown != tc.unknown {
			t.Fatal(kind, r)
		}
	}
	for _, tc := range []struct {
		original, path    string
		missing, trailing bool
	}{{"/a?", "", false, true}, {"/a", "", false, false}, {"", "/a", true, false}} {
		p.fields = []string{"timestamp", "client_ip", "url", "path"}
		r, ok := p.delimitedRecord([]string{"2026-12-15T09:14:02Z", "192.0.2.21", tc.original, tc.path})
		if !ok || r.QueryUnknown != tc.missing || r.TargetUnknown != tc.missing || r.TrailingQuestion != tc.trailing {
			t.Fatal(tc, r)
		}
	}
}

func TestQueryAvailability(t *testing.T) {
	base := fields{"time": "2026-12-15T09:14:02Z", "ip": "192.0.2.21", "method": "GET", "status": "200"}
	for _, tc := range []struct {
		f                 fields
		unknown, trailing bool
	}{
		{fields{"path": "/reports"}, true, false},
		{fields{"RequestPath": "/reports"}, true, false},
		{fields{"RequestPath": "/reports?all=1"}, false, false},
		{fields{"path": "/reports", "url": "/reports?all=1"}, true, false},
		{fields{"path": "/reports", "query": ""}, false, false},
		{fields{"path": "/reports", "query": "all=1"}, false, false},
		{fields{"url.path": "/reports"}, true, false},
		{fields{"url.original": "/reports"}, false, false},
		{fields{"cs-uri-stem": "/reports"}, true, false},
		{fields{"cs-uri-stem": "/reports", "cs-uri-query": "-"}, false, false},
		{fields{"request": "GET /reports? HTTP/1.1"}, false, true},
		{fields{"request_uri": "/reports?"}, false, true},
		{fields{"request_uri": "/reports"}, false, false},
	} {
		for k, v := range base {
			tc.f[k] = v
		}
		r, ok := fromFields(tc.f)
		if !ok || r.QueryUnknown != tc.unknown || r.TrailingQuestion != tc.trailing {
			t.Errorf("%v = %t %t %t", tc.f, ok, r.QueryUnknown, r.TrailingQuestion)
		}
	}
	for _, uri := range []string{"/path", "/path?", "/path?all=1"} {
		row, ok := Parse(`192.0.2.21 - - [15/Dec/2026:09:00:00 +0000] "GET ` + uri + ` HTTP/1.1" 200 8192 "-" "Browser"`)
		if !ok || row.QueryUnknown || row.TrailingQuestion != (uri == "/path?") {
			t.Fatal(uri, row)
		}
	}
}
