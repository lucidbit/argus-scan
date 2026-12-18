package logs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestIISColumnsAndFileBoundaries(t *testing.T) {
	var p Parser
	head := "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status sc-bytes time-taken"
	row := "2026-12-01 07:18:51 10.0.0.5 POST /login src=test 443 - 192.0.2.5 Example+Browser - 403 1 0 91 124"
	if _, f := p.Parse(head); f != "header" {
		t.Fatal(f)
	}
	r, f := p.Parse(row)
	if f != "iis-w3c" || r.IP != "192.0.2.5" || r.Host != "10.0.0.5:443" || r.Agent != "Example Browser" || r.URI() != "/login?src=test" || r.Status != 403 || r.DurationMS != 124 || r.Size != 91 || r.Time.Hour() != 7 {
		t.Fatal(r)
	}
	if _, f = p.Parse(row + " extra"); f != "" {
		t.Fatal("ambiguous layout")
	}
	p.Parse("#Fields: c-ip cs-method date time cs-uri-stem")
	r, f = p.Parse("2001:db8::5 GET 2026-12-01 07:19:09 /health")
	if f == "" || r.IP != "2001:db8::5" || r.Status != -1 || r.Size != -1 || r.Agent != "" {
		t.Fatal(r)
	}
	if _, f = p.Parse("#Fields: date c-ip c-ip"); f != "" {
		t.Fatal("duplicate column")
	}
	if _, f = p.Parse(row); f != "" {
		t.Fatal("old header survived invalid replacement")
	}
}

// IIS logs non-ASCII stem characters unescaped. Unicode spaces and line
// separators belong to the value: only ASCII spaces and tabs separate columns.
func TestIISUnicodeSpacesStayInTheStem(t *testing.T) {
	var p Parser
	p.Parse("#Software: Microsoft Internet Information Services 10.0")
	p.Parse("#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken")
	for _, sep := range []string{"\u2028", "\u2029", "\u0085", "\u00a0", "\u3000", "\u1680", "\u200a"} {
		stem := "/(X(A))/:\u201d,1)" + sep + "x/.../Windows/default.aspx/"
		r, f := p.Parse("2026-12-10 08:01:00 10.0.0.5 GET " + stem + ` \..\..?x 443 - 192.0.2.11 Mozilla/5.0 - 500 0 0 210`)
		if f != "iis-w3c" || r.IP != "192.0.2.11" || r.Status != 500 || r.Query != `\..\..?x` || !strings.Contains(r.Path, "default.aspx") {
			t.Errorf("%U: %q %+v", []rune(sep)[0], f, r)
		}
	}
	r, f := p.Parse("2026-12-10 08:01:01\t10.0.0.5 GET /a - 443 - 192.0.2.11 Mozilla/5.0 - 200 0 0 1")
	if f != "iis-w3c" || r.Path != "/a" || r.Status != 200 {
		t.Fatalf("tab separator: %q %+v", f, r)
	}
}

// An ANSI-encoded IIS log replaces characters outside its code page with a
// question mark. The stem keeps it and the query column stays separate.
func TestIISStemQuestionMarkIsNotAQuery(t *testing.T) {
	var p Parser
	p.Parse("#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken")
	r, f := p.Parse("2026-12-08 01:00:01 198.51.100.20 GET /k_\x94,1)?x/.../default.aspx/ \\..\\..?x 80 - 192.0.2.33 fx - 500 0 0 1")
	if f != "iis-w3c" || r.Path != "/k_\x94,1)?x/.../default.aspx/" || r.Query != `\..\..?x` || r.Status != 500 {
		t.Fatalf("%q %+v", f, r)
	}
	r, f = p.Parse("2026-12-08 01:00:02 198.51.100.20 GET /k?.txt - 80 - 192.0.2.33 fx - 404 0 2 1")
	if f != "iis-w3c" || r.Path != "/k?.txt" || r.Query != "" || r.URI() != "/k?.txt" {
		t.Fatalf("%q %+v", f, r)
	}
}

// IIS can drop cs-method from a site log. The record keeps its target, the
// method stays unknown and coverage counts a missing core field.
func TestIISWithoutMethodColumn(t *testing.T) {
	var p Parser
	p.Parse("#Software: Microsoft Internet Information Services 10.0")
	if _, f := p.Parse("#Fields: date time c-ip cs-uri-query cs-uri-stem sc-status X-Forwarded-For"); f != "header" {
		t.Fatal(f)
	}
	r, f := p.Parse("2026-12-08 02:00:00 198.51.100.40 a=%22,1)%0a /x.txt 404 203.0.113.99")
	if f != "iis-w3c" || r.Method != "" || r.URI() != "/x.txt?a=%22,1)%0a" || r.Status != 404 || r.IP != "198.51.100.40" {
		t.Fatalf("%q %+v", f, r)
	}
	if _, f = p.Parse("2026-12-08 02:00:01 198.51.100.40 - x.txt 404 -"); f != "" {
		t.Fatal("relative stem accepted")
	}
	// A layout that logs the method still rejects a row without one.
	p.Parse("#Fields: date time c-ip cs-method cs-uri-stem sc-status")
	if _, f = p.Parse("2026-12-08 02:00:02 198.51.100.40 - /x.txt 404"); f != "" {
		t.Fatal("missing method accepted")
	}
	// HTTP.sys and CloudFront logs always carry the method.
	if _, f = p.Parse("#Fields: date time c-ip c-port s-ip s-port cs-version cs-uri sc-status s-reason s-queuename"); f != "" {
		t.Fatal("HTTPERR header without method accepted")
	}
}

// IIS 8.5 custom fields can log request headers. Cookies stay out.
func TestIISCustomHeaderFields(t *testing.T) {
	var p Parser
	p.Parse("#Software: Microsoft Internet Information Services 10.0")
	p.Parse("#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status cs(User-Agent) cs(Cookie) X-Forwarded-For X-Cmd cs(X-C) cs(Empty)")
	r, f := p.Parse("2026-12-18 10:39:08 192.0.2.7 GET /x - 200 Mozilla/5.0 sid=secret 203.0.113.9 cmd+/c+whoami whoami - ")
	if f != "iis-w3c" || r.Headers != "x-cmd: cmd /c whoami\nx-c: whoami\n" {
		t.Fatalf("%q %q", f, r.Headers)
	}
	if r.Win32Status != 0 {
		t.Errorf("win32 status without a column: %d", r.Win32Status)
	}
	p.Parse("#Fields: date time c-ip cs-method cs-uri-stem sc-status sc-substatus sc-win32-status")
	if w, f := p.Parse("2026-12-18 14:55:01 192.0.2.7 GET /x 400 0 2148734208"); f != "iis-w3c" || w.Win32Status != 2148734208 || w.Status != 400 {
		t.Errorf("win32 status: %q %+v", f, w)
	}
	if v, ok := r.Header("X-CMD"); !ok || v != "cmd /c whoami" {
		t.Errorf("lookup %q %v", v, ok)
	}
	if _, ok := r.Header("cookie"); ok || strings.Contains(r.Headers, "secret") {
		t.Error("cookie kept")
	}
}

func TestStructuredFieldMeanings(t *testing.T) {
	var p Parser
	for _, tc := range []struct {
		name, line, format, host, point, client, uri string
		status, origin                               int
		size, ms                                     int64
	}{
		{"nginx", `{"time_iso8601":"2026-12-01T10:00:00+02:00","remote_addr":"192.0.2.1","request_method":"GET","request_uri":"/test?q=x","http_x_forwarded_for":"192.0.2.9","host":"Shop.Example","status":"200","body_bytes_sent":12,"request_time":"0.097"}`, "json", "shop.example", "", "192.0.2.1", "/test?q=x", 200, 0, 12, 97},
		{"edge", `{"ts":"2026-12-01T08:00Z","observation_point":"edge","client_ip":"192.0.2.1","host":"shop.example","method":"GET","path":"/a","edge_status":403,"origin_status":200}`, "json", "shop.example", "edge", "192.0.2.1", "/a", 403, 200, -1, 0},
		{"caddy", `{"ts":1796112000,"request":{"remote_ip":"2001:db8::1","host":"one.test","uri":"/","method":"GET","headers":{"User-Agent":["Example"]}},"status":204,"size":0}`, "json", "one.test", "", "2001:db8::1", "/", 204, 0, 0, 0},
		{"alb", `http 2026-12-01T08:00:00Z app/test/123 192.0.2.1:50001 192.0.2.21:443 -1 0.006 -1 502 500 174 1451 "GET https://one.test/api HTTP/1.1" "Test" - - -`, "alb", "one.test", "alb", "192.0.2.1", "/api", 502, 500, 1451, 6},
		{"vhost", "A.TEST:443 " + sample, "combined", "a.test:443", "", "203.0.113.7", "/search?q=a%20b", 200, 0, 512, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, f := p.Parse(tc.line)
			if f != tc.format || r.Host != tc.host || r.Point != tc.point || r.IP != tc.client || r.URI() != tc.uri || r.Status != tc.status || r.OriginStatus != tc.origin || r.Size != tc.size || r.DurationMS != tc.ms || r.Time.Location() != time.UTC {
				t.Fatalf("%s %+v", f, r)
			}
			if tc.name == "nginx" && (r.Time.Hour() != 8 || r.Forwarded != "192.0.2.9") {
				t.Fatal(r)
			}
		})
	}
	for _, text := range []string{`{"ts":"bad"}`, `{"ts":123456,"path":"/","method":"GET","x_forwarded_for":"10.0.0.1"}`, `{"ts":123456,"client_ip":"10.0.0.1","request":"GET /a HTTP/1.1","path":"/b"}`, `{"ts":123456,"client_ip":"10.0.0.1","method":"GET","path":"/","status":912}`, `http 2026-12-01T08:00:00Z app/x`} {
		if _, f := p.Parse(text); f != "" {
			t.Error("accepted missing or ambiguous fields")
		}
	}
}

func TestPhysicalDigestAndCoverage(t *testing.T) {
	raw := zipped(t, "#Software: Microsoft\r\n#Fields: date time c-ip cs-method cs-uri-stem\r\n2026-12-01 08:00:00 192.0.2.9 GET /\r\nbroken\n")
	var where string
	stats, err := Read(context.Background(), []Input{{Path: "-"}}, bytes.NewReader(raw), nil, func(r Request) error { where = r.Where(); return nil })
	if err != nil || stats.Files[0].SHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) || stats.Files[0].Headers != 2 || stats.Skipped != 1 || stats.MissingAgent != 1 || stats.MissingSize != 1 || stats.MissingStatus != 1 || where != "<stdin>:3" {
		t.Fatal(err, stats, where)
	}
}

func FuzzStructured(f *testing.F) {
	for _, s := range []string{sample, `{"ts":1234,"ip":"192.0.2.7","request":"GET / HTTP/1.1"}`, "#Fields: date time", "http t -", "2026-12-01 10:00:00 192.0.2.2 GET /"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, line string) {
		p := new(Parser)
		p.Parse("#Fields: date time c-ip cs-method cs-uri-stem")
		r, kind := p.Parse(line)
		if kind != "" && kind != "header" && (r.IP == "" || strings.ContainsRune(r.Agent, '\n') || r.Time.Year() < 1 || r.Time.Year() > 9999) {
			t.Fatal("invalid observation")
		}
	})
}
