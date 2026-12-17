package logs

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

const sample = `203.0.113.7 - - [20/Nov/2026:10:00:05 +0000] "GET /search?q=a%20b HTTP/1.1" 200 512 "https://example.com/" "curl/7.88.1"`

func TestCombined(t *testing.T) {
	want := Request{Precision: "second", Time: time.Date(2026, 11, 20, 10, 0, 5, 0, time.UTC), IP: "203.0.113.7", Method: "GET", Path: "/search", Query: "q=a%20b", Status: 200, Size: 512, Referer: "https://example.com/", Agent: "curl/7.88.1", SourceBytes: len(sample)}
	r, ok := Parse(sample)
	if !ok || r != want || r.URI() != "/search?q=a%20b" {
		t.Fatalf("got %+v", r)
	}
}

func TestCommonAndMalformedLines(t *testing.T) {
	for _, tc := range []struct {
		line, method, uri, user string
		status                  int
		size                    int64
	}{
		{`198.51.100.1 - alice [20/Nov/2026:10:00:05 +0000] "POST /login HTTP/1.0" 302 -`, "POST", "/login", "alice", 302, -1},
		{`::1 - - [1/nov/2026:10:00:05] "get http://example.com/a?b=1 HTTP/2" 200 0`, "GET", "/a?b=1", "", 200, 0},
		{`::1 - - [1/Nov/2026:10:00:05] "GET https://example.com?q=1" - -`, "GET", "/?q=1", "", -1, -1},
		{`::1 - - [1/Nov/2026:10:00:05] "\x16\x03\x01" 400 157`, "", `\x16\x03\x01`, "", 400, 157},
	} {
		r, ok := Parse(tc.line)
		if !ok || r.Method != tc.method || r.URI() != tc.uri || r.User != tc.user || r.Status != tc.status || r.Size != tc.size || r.Agent != "" {
			t.Errorf("%s got %+v", tc.line, r)
		}
	}
	for _, line := range []string{"", `{"message":"hi"}`, sample[:34], strings.Replace(sample, "200", "xxx", 1), strings.Replace(sample, "512", "-1", 1), strings.Replace(sample, "20/Nov", "31/Feb", 1)} {
		if _, ok := Parse(line); ok {
			t.Errorf("unexpected match for %q", line)
		}
	}
}

func TestClock(t *testing.T) {
	for _, tc := range []struct{ raw, utc string }{
		{"20/Nov/2026:12:00:00 +0200", "2026-11-20T10:00:00Z"},
		{"1/Jan/2027:01:00:00.1234567+0400", "2026-12-31T21:00:00.1234567Z"},
		{"20/Nov/2026:10:00:00", "2026-11-20T10:00:00Z"},
		{"2026-11-20T10:00:00Z", ""}, {"00/Mar/2026:00:00:00", ""}, {"1/Mar/2026:00:00:00 +2460", ""},
	} {
		got, ok := parseTime(tc.raw)
		if ok != (tc.utc != "") || ok && got.Format(time.RFC3339Nano) != tc.utc {
			t.Errorf("%q got %v %t", tc.raw, got, ok)
		}
	}
}

func TestEscapedFields(t *testing.T) {
	line := strings.Replace(sample, "curl/7.88.1", `say \"hi\" `+"\x1b[31m\u202e\u200b", 1)
	r, ok := Parse("\x1b[2J" + line)
	if !ok || r.IP != `\x1b[2J203.0.113.7` || r.Agent != `say "hi" \x1b[31m\u202e\u200b` {
		t.Fatalf("%+v", r)
	}
}

func TestAddressScope(t *testing.T) {
	for _, ip := range []string{"10.20.0.3", "172.21.0.2", "192.168.1.5", "127.0.0.1", "fd00::1", "::1"} {
		if !Local(ip) {
			t.Error(ip)
		}
	}
	for _, ip := range []string{"172.32.0.1", "203.0.113.5", "8.8.8.8", "2001:db8::1", "not-an-ip"} {
		if Local(ip) {
			t.Error(ip)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{sample, "", sample[:40], "\xff\x00"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, ok := Parse(s)
		if ok && (!utf8.ValidString(r.URI()) || r.Time.Location() != time.UTC || r.IP == "" || strings.ContainsAny(r.Agent, "\n\r\x1b")) {
			t.Fatalf("invalid parsed record %+v", r)
		}
	})
}
