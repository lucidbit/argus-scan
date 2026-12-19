package logs

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Reduced, re-identified examples based on the AWS, Zeek and IRTEX
// sample layouts linked in docs/detection.md. No actual session IDs.
const cfFields = "#Fields: date time x-edge-location sc-bytes c-ip cs-method cs(Host) cs-uri-stem sc-status cs(Referer) cs(User-Agent) cs-uri-query cs(Cookie) x-edge-result-type x-edge-request-id x-host-header cs-protocol cs-bytes time-taken x-forwarded-for ssl-protocol ssl-cipher x-edge-response-result-type cs-protocol-version"
const cfLine = "2019-12-04\t21:02:31\tLAX1\t392\t192.0.2.100\tGET\tcdn.example\t/index.html\t200\t-\tSample%20Browser+1\tid=8\t-\tHit\tcf-123\tShop.Example\thttps\t412\t0.031\t192.0.2.8\t-\t-\tHit\tHTTP/2.0"
const pipeFields = `"time"|"client_ip"|"method"|"host"|"url"|"status"|"bytes"|"request_length"|"request_time"|"user_agent"|"referer"|"user"|"x_forwarded_for"`
const pipeRow = `"2026-12-07T10:00:00Z"|"192.0.2.22"|"GET"|"Shop.Example"|"/item?color=red|blue"|"200"|"131"|"102"|"0.013"|"Browser"|"h"|"-"|"192.0.2.44"`
const zeekFields = "#fields\tts\tuid\tid.orig_h\tid.resp_h\tmethod\thost\turi\tuser_agent\trequest_body_len\tresponse_body_len\tstatus_code"
const zeekRow = "1591367999.512593\tConnection1\t192.0.2.2\t192.0.2.1\tGET\tShop.Example\t/index.html\tTest Client\t78\t31\t200"
const zeekJSON = `{"ts":1591367999.512593,"uid":"Connection1","id.orig_h":"192.0.2.2","id.resp_h":"192.0.2.1","method":"GET","host":"Shop.Example","uri":"/index.html","user_agent":"Test Client","request_body_len":78,"response_body_len":31,"status_code":200}`

func TestCloudFrontProvenance(t *testing.T) {
	var p Parser
	for _, s := range []string{"#Version: 1.0", cfFields} {
		if _, f := p.Parse(s); f != "header" {
			t.Fatal("missing header")
		}
	}
	for _, result := range []string{"Hit", "Miss", "Error", "LimitExceeded"} {
		r, f := p.Parse(strings.ReplaceAll(cfLine, "Hit", result))
		if f != "cloudfront" || r.Point != "cloudfront" || !r.AtEdge() || r.AtOrigin() || r.Origin() != 0 || r.Status != 200 || r.EdgeAction != "" || r.DurationMS != 31 || r.Size != 392 ||
			r.IP != "192.0.2.100" || r.Host != "shop.example" || r.Agent != "Sample Browser+1" || r.Forwarded != "192.0.2.8" || r.URI() != "/index.html?id=8" || r.IDKind != "cloudfront" || r.RequestID != "cf-123" {
			t.Fatalf("%s %q %+v", result, f, r)
		}
	}
	for _, status := range []string{"000", "-"} {
		line := strings.Replace(cfLine, "\t200\t", "\t"+status+"\t", 1)
		r, f := p.Parse(strings.Replace(line, "Shop.Example", "-", 1))
		if f != "cloudfront" || r.Status != -1 || r.Origin() != 0 || r.Host != "cdn.example" {
			t.Fatal("wrong fallback")
		}
	}
	for _, bad := range []string{cfLine + "\textra", strings.Replace(cfLine, "\t200\t", "\t999\t", 1), strings.Replace(cfLine, "192.0.2.100", "-", 1)} {
		if _, f := p.Parse(bad); f != "" {
			t.Fatal("bad CloudFront record accepted")
		}
	}
	for _, head := range []string{cfFields + " origin_status", cfFields + " cs-host", cfFields + " C-IP"} {
		p.Parse(cfFields)
		if _, f := p.Parse(head); f != "" {
			t.Fatal("conflicting columns accepted")
		}
		if _, f := p.Parse(cfLine); f != "" {
			t.Fatal("old columns survived a bad header")
		}
	}
	p.Parse("#Fields: date time c-ip cs-method cs-uri-stem sc-status")
	r, f := p.Parse("2026-12-01 10:00:00 192.0.2.1 GET / 200")
	if f != "w3c" || r.Origin() != 0 || r.AtEdge() {
		t.Fatal("generic W3C promoted to an observation point")
	}
}

func TestProviderColumns(t *testing.T) {
	var p Parser
	p.Parse(zeekFields)
	for _, s := range []string{zeekRow, zeekJSON} {
		r, f := p.Parse(s)
		if !strings.HasPrefix(f, "zeek") || r.Point != "zeek" || r.AtOrigin() || r.AtEdge() || r.Origin() != 0 || r.IP != "192.0.2.2" || r.Size != 31 || r.Status != 200 || r.Agent != "Test Client" || r.RequestID != "" || r.Precision != "microsecond" || r.Time.Nanosecond() != 512593000 {
			t.Fatal(f, r)
		}
	}
	for _, s := range []string{zeekRow + "\textra", strings.Replace(zeekJSON, `"uid":`, `"remote_addr":"192.0.2.10","uid":`, 1)} {
		if _, f := p.Parse(s); f != "" {
			t.Fatal("ambiguous Zeek columns")
		}
	}
	p.Parse("#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri streamid sc-status s-siteid s-reason s-queuename")
	r, f := p.Parse("2026-12-07 10:00:00 192.0.2.8 50123 192.0.2.7 443 HTTP/1.1 GET /p?i=1 - 400 - BadRequest -")
	if f != "iis-httperr" || r.Origin() != 0 || !r.AtEdge() || r.URI() != "/p?i=1" || r.Status != 400 || r.Size != -1 || r.Host != "192.0.2.7:443" {
		t.Fatal(f, r)
	}
	p = Parser{}
	p.Parse(pipeFields)
	r, f = p.Parse(pipeRow)
	if f != "pipe" || r.URI() != "/item?color=red|blue" || r.Host != "shop.example" || r.DurationMS != 13 || r.Size != 131 || r.Forwarded != "192.0.2.44" || r.Origin() != 0 {
		t.Fatal(f, r)
	}
	if _, f = p.Parse(pipeRow + "|x"); f != "" {
		t.Fatal("wrong count")
	}
	p = Parser{}
	pipe := "2026-12-07T10:00:00Z|192.0.2.20|GET|/ok|200|30|Test|pass|opaque"
	if _, f = p.Parse(pipe); f != "" {
		t.Fatal("headerless pipe requires a selection")
	}
	p.required = "pipe"
	r, f = p.Parse(pipe)
	if f != "pipe" || r.EdgeAction != "allow" || !r.AtEdge() || r.RequestID != "" || r.Origin() != 0 || r.User != "" {
		t.Fatal(f, r)
	}
}

func TestProxyLayouts(t *testing.T) {
	const classic = `2015-05-13T23:39:43.945958Z lb 192.0.2.11:2817 192.0.2.12:80 0.000073 0.001048 0.000057 502 500 0 29 "GET http://shop.example/path HTTP/1.1" "Sample" - -`
	const ha = `Dec  7 10:00:00 lb01 haproxy[2211]: 192.0.2.20:40001 [07/Dec/2026:10:00:00.123] frontend backend/s1 0/0/1/30/31 503 1534 - - ---- 3/3/0/0/0 0/0 "GET /index.html HTTP/1.1"`
	const iso = `web.example 192.0.2.22 - 2026-12-07 10:00:00.001 +0200 GET HTTP/1.1 200 1534 + 0 31000 "/index.html" "-" "Test Client"`
	var p Parser
	r, f := p.Parse(classic)
	if f != "aws-elb" || !r.AtEdge() || r.Origin() != 500 || r.Status != 502 || r.DurationMS != 1 || r.Host != "shop.example" || r.Size != 29 || r.Precision != "microsecond" {
		t.Fatal(f, r)
	}
	r, f = p.Parse(strings.Replace(classic, "502 500", "502 -", 1))
	if f != "aws-elb" || r.Origin() != 0 {
		t.Fatal("missing ELB backend")
	}
	r, f = p.Parse(ha)
	if f != "haproxy" || !r.AtEdge() || r.Status != 503 || r.Origin() != 0 || r.Agent != "" || r.Time.Nanosecond() != 123000000 || r.Size != 1534 {
		t.Fatal(f, r)
	}
	r, f = p.Parse(iso)
	if f != "iso-custom" || r.Origin() != 0 || r.DurationMS != 31 || r.Time.Hour() != 8 || r.Agent != "Test Client" || r.Precision != "millisecond" {
		t.Fatal(f, r)
	}
	for _, bad := range []string{strings.Replace(classic, "502 500", "502 xxx", 1), strings.Replace(ha, "[07/", "[90/", 1), strings.TrimSuffix(iso, `"`)} {
		if _, f = p.Parse(bad); f != "" {
			t.Fatal("malformed proxy record")
		}
	}
}
func TestLayoutSelection(t *testing.T) {
	for _, layout := range []string{"cloudfront", "iis-w3c"} {
		data := cfFields + "\n" + cfLine + "\n"
		s, e := ReadSelected(context.Background(), []Input{{Path: "-"}}, strings.NewReader(data), nil, Selection{Format: layout}, func(r Request) error {
			if r.Line != 2 || r.Offset != int64(len(cfFields)+1) || r.Time.Location() != time.UTC {
				return fmt.Errorf("source identity changed")
			}
			return nil
		})
		if e != nil || s.OriginKnown != 0 || s.Skipped+s.Requests != 1 || (s.Requests == 1) != (layout == "cloudfront") {
			t.Fatal(layout, s, e)
		}
	}
}
func FuzzProviderHeaders(f *testing.F) {
	for _, pair := range [][2]string{{cfFields, cfLine}, {pipeFields, pipeRow}, {zeekFields, zeekRow}, {"", zeekJSON},
		{"", gcpLB}, {"", frontDoor}, {"", appGateway}, {"_time,clientip,method,uri,status", "2026-11-10 10:00:00 UTC,192.0.2.1,GET,/,200"},
		{"time\tip\tmethod\turl", "1762768800123\t192.0.2.1\tGET\t/"}, {"", `<134>1 2026-11-10T10:00:00Z h nginx - - - 192.0.2.1 - - [10/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1`}} {
		f.Add(pair[0], pair[1])
	}
	f.Fuzz(func(t *testing.T, header, row string) {
		var p Parser
		p.Parse(header)
		r, layout := p.Parse(row)
		switch layout {
		case "cloudfront", "zeek", "zeek-json", "iis-httperr", "haproxy", "azure-front-door":
			if r.Origin() != 0 || r.IP == "" || r.Time.Year() < 1 {
				t.Fatal("invalid provider observation")
			}
		case "gcp-http", "azure-app-gateway", "csv", "tsv":
			if r.IP == "" || r.Path == "" || r.Time.Year() < 1 || r.Time.Year() > 9999 {
				t.Fatal("invalid export observation")
			}
		}
	})
}
