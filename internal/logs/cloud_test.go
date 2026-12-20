package logs

import (
	"net/netip"
	"strings"
	"testing"
)

const gcpLB = `{"insertId":"1x","httpRequest":{"requestMethod":"GET","requestUrl":"https://Shop.Example:443/products?id=7","requestSize":"88","status":200,"responseSize":"5120","userAgent":"Mozilla/5.0","remoteIp":"198.51.100.7","referer":"https://shop.example/","latency":"0.012500s","protocol":"HTTP/1.1"},"resource":{"type":"http_load_balancer","labels":{"backend_service_name":"web"}},"timestamp":"2026-11-10T10:00:00.123456Z","jsonPayload":{"@type":"type.googleapis.com/google.cloud.loadbalancing.type.LoadBalancerLogEntry","statusDetails":"response_sent_by_backend"}}`

func TestGCPLoadBalancer(t *testing.T) {
	var p Parser
	r, f := p.Parse(gcpLB)
	if f != "gcp-http" || r.Point != "gcp-lb" || !r.AtEdge() || r.Status != 200 || r.Origin() != 200 || r.IP != "198.51.100.7" ||
		r.Host != "shop.example" || r.URI() != "/products?id=7" || r.Size != 5120 || r.Agent != "Mozilla/5.0" || r.Referer != "https://shop.example/" ||
		r.DurationMS != 13 || r.Precision != "microsecond" || r.EdgeAction != "" {
		t.Fatalf("%q %+v", f, r)
	}
	// Only the backend's own response is an origin status.
	r, _ = p.Parse(strings.Replace(gcpLB, "response_sent_by_backend", "response_from_cache", 1))
	if r.Origin() != 0 || r.Status != 200 {
		t.Fatalf("cache: %+v", r)
	}
	r, _ = p.Parse(strings.Replace(gcpLB, `"statusDetails":"response_sent_by_backend"`, `"statusDetails":"denied_by_security_policy","enforcedSecurityPolicy":{"name":"waf","outcome":"DENY"}`, 1))
	if r.EdgeAction != "block" || r.Origin() != 0 {
		t.Fatalf("Cloud Armor: %+v", r)
	}
	r, _ = p.Parse(strings.Replace(gcpLB, `"statusDetails"`, `"enforcedSecurityPolicy":{"outcome":"ACCEPT"},"statusDetails"`, 1))
	if r.EdgeAction != "allow" {
		t.Fatalf("Cloud Armor accept: %+v", r)
	}
	// An edge security policy, in front of Cloud CDN, decides first.
	r, _ = p.Parse(strings.Replace(gcpLB, `"statusDetails":"response_sent_by_backend"`, `"statusDetails":"denied_by_security_policy","enforcedEdgeSecurityPolicy":{"name":"edge","outcome":"DENY"}`, 1))
	if r.EdgeAction != "block" || r.Origin() != 0 {
		t.Fatalf("edge policy: %+v", r)
	}
	// Cloud Run logs the same object without load balancer semantics.
	r, f = p.Parse(strings.Replace(gcpLB, "http_load_balancer", "cloud_run_revision", 1))
	if f != "gcp-http" || r.Point != "gcp" || r.AtEdge() || r.AtOrigin() || r.Origin() != 0 {
		t.Fatalf("Cloud Run: %q %+v", f, r)
	}
	for _, bad := range []string{
		strings.Replace(gcpLB, `"remoteIp":"198.51.100.7"`, `"remoteIp":"not-an-ip"`, 1),
		strings.Replace(gcpLB, `"status":200`, `"status":2000`, 1),
		strings.Replace(gcpLB, `"insertId":"1x",`, `"insertId":"1x","httpRequest.status":"500",`, 1),
	} {
		if _, f := p.Parse(bad); f != "" {
			t.Errorf("accepted %s", bad)
		}
	}
}

const frontDoor = `{"time":"2026-11-10T10:00:01.0000000Z","resourceId":"/SUBSCRIPTIONS/X/PROVIDERS/MICROSOFT.CDN/PROFILES/FD","category":"FrontDoorAccessLog","operationName":"Microsoft.Cdn/Profiles/AccessLog/Write","properties":{"trackingReference":"0TeQAZAAAAAB","httpMethod":"POST","httpVersion":"1.1.0.0","requestUri":"https://shop.example:443/login?next=%2F","hostName":"shop.example","requestBytes":"512","responseBytes":"903","userAgent":"curl/8.4.0","clientIp":"198.51.100.8","socketIp":"198.51.100.8","timeTaken":"0.051","httpStatusCode":"401","httpStatusDetails":"401","cacheStatus":"CONFIG_NOCACHE","rulesEngineMatchNames":[]}}`

const appGateway = `{"timeStamp":"2026-11-10T10:00:02+00:00","resourceId":"/SUBSCRIPTIONS/X/PROVIDERS/MICROSOFT.NETWORK/APPLICATIONGATEWAYS/AG","operationName":"ApplicationGatewayAccess","category":"ApplicationGatewayAccessLog","properties":{"instanceId":"appgw_1","clientIP":"198.51.100.9","httpMethod":"GET","requestUri":"/api/items","originalRequestUriWithArgs":"/api/items?page=2","userAgent":"Mozilla/5.0","httpStatus":502,"httpVersion":"HTTP/1.1","receivedBytes":120,"sentBytes":340,"timeTaken":0.25,"host":"10.0.0.4","originalHost":"API.Example","serverRouted":"10.0.0.4:443","serverStatus":"-","transactionId":"a1b2"}}`

func TestAzureAccessLogs(t *testing.T) {
	var p Parser
	r, f := p.Parse(frontDoor)
	if f != "azure-front-door" || r.Point != "azure-front-door" || !r.AtEdge() || r.Origin() != 0 || r.Status != 401 || r.Method != "POST" ||
		r.URI() != "/login?next=%2F" || r.Host != "shop.example" || r.Size != 903 || r.DurationMS != 51 || r.IDKind != "azure-front-door" || r.RequestID != "0TeQAZAAAAAB" {
		t.Fatalf("%q %+v", f, r)
	}
	r, f = p.Parse(strings.Replace(frontDoor, "FrontDoorAccessLog", "AzureCdnAccessLog", 1))
	if f != "azure-front-door" || r.Point != "azure-cdn" || !r.AtEdge() {
		t.Fatalf("CDN: %q %+v", f, r)
	}
	r, f = p.Parse(appGateway)
	if f != "azure-app-gateway" || !r.AtEdge() || r.Status != 502 || r.Origin() != 0 || r.URI() != "/api/items?page=2" || r.Host != "api.example" || r.Size != 340 || r.DurationMS != 250 {
		t.Fatalf("%q %+v", f, r)
	}
	// The backend status stays separate from the gateway's.
	r, _ = p.Parse(strings.Replace(strings.Replace(appGateway, `"serverStatus":"-"`, `"serverStatus":"200"`, 1), `"httpStatus":502`, `"httpStatus":200`, 1))
	if r.Status != 200 || r.Origin() != 200 {
		t.Fatalf("backend: %+v", r)
	}
	// Version 1 logs whole milliseconds.
	r, _ = p.Parse(strings.Replace(appGateway, `"timeTaken":0.25`, `"timeTaken":109`, 1))
	if r.DurationMS != 109 {
		t.Fatalf("v1 duration: %d", r.DurationMS)
	}
	if _, f := p.Parse(strings.Replace(frontDoor, "FrontDoorAccessLog", "FrontDoorHealthProbeLog", 1)); f != "" {
		t.Fatal("health probe log read as access")
	}
	// Version 1 logs the query apart from the path.
	v1 := strings.Replace(appGateway, `"originalRequestUriWithArgs":"/api/items?page=2",`, "", 1)
	v1 = strings.Replace(v1, `"requestUri":"/api/items"`, `"requestUri":"/api/items","requestQuery":"page=2"`, 1)
	if r, _ := p.Parse(v1); r.URI() != "/api/items?page=2" {
		t.Fatalf("v1 query: %s", r.URI())
	}
}

// Front Door takes clientIp from X-Forwarded-For, which the client writes.
// The address that connected is the client unless a trusted proxy sent it.
func TestFrontDoorClientAddress(t *testing.T) {
	var p Parser
	forged := strings.Replace(frontDoor, `"clientIp":"198.51.100.8"`, `"clientIp":"192.0.2.200"`, 1)
	r, _ := p.Parse(forged)
	if r.IP != "198.51.100.8" || r.Forwarded != "192.0.2.200" {
		t.Fatalf("forged clientIp: %+v", r)
	}
	if sel := (Selection{Trusted: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}}); !sel.resolve(&r) || r.IP != "192.0.2.200" || r.Peer != "198.51.100.8" {
		t.Fatalf("behind a trusted proxy: %+v", r)
	}
	// Classic Front Door logs only clientIp.
	r, _ = p.Parse(strings.Replace(frontDoor, `,"socketIp":"198.51.100.8"`, "", 1))
	if r.IP != "198.51.100.8" || r.Forwarded != "" {
		t.Fatalf("classic: %+v", r)
	}
}

func TestECSRecords(t *testing.T) {
	var p Parser
	nested := `{"@timestamp":"2026-11-10T10:00:03.5Z","source":{"ip":"198.51.100.10"},"client":{"ip":"203.0.113.1"},"http":{"request":{"method":"GET","referrer":"https://ref.example/","id":"req-1"},"response":{"status_code":404,"body":{"bytes":17}}},"url":{"path":"/wp-login.php","query":"x=1","domain":"Blog.Example"},"user_agent":{"original":"Go-http-client/1.1"},"user":{"name":"ann"},"event":{"duration":12500000}}`
	r, f := p.Parse(nested)
	if f != "json" || r.IP != "198.51.100.10" || r.Method != "GET" || r.URI() != "/wp-login.php?x=1" || r.Host != "blog.example" || r.Status != 404 || r.Size != 17 ||
		r.Agent != "Go-http-client/1.1" || r.Referer != "https://ref.example/" || r.User != "ann" || r.DurationMS != 13 || r.RequestID != "req-1" || r.IDKind != "request" {
		t.Fatalf("%q %+v", f, r)
	}
	// An Elasticsearch hit holds the record in _source.
	r, f = p.Parse(`{"_index":"logs-nginx","_id":"a","_source":` + nested + `}`)
	if f != "json" || r.IP != "198.51.100.10" || r.Status != 404 {
		t.Fatalf("_source: %q %+v", f, r)
	}
	// A flattened and a nested mapping of the same key are ambiguous.
	if _, f := p.Parse(strings.Replace(nested, `{"@timestamp"`, `{"source.ip":"192.0.2.1","@timestamp"`, 1)); f != "" {
		t.Fatal("duplicate flattened key accepted")
	}
	// Caddy's nested request keeps its special form.
	caddy := `{"ts":1762768800.5,"request":{"remote_ip":"192.0.2.3","host":"c.example","method":"GET","uri":"/x","headers":{"User-Agent":["UA"]}},"status":200,"size":3}`
	if r, f := p.Parse(caddy); f != "json" || r.IP != "192.0.2.3" || r.Agent != "UA" || r.URI() != "/x" {
		t.Fatalf("Caddy: %q %+v", f, r)
	}
	if _, f := p.Parse(`{"request.ip":"192.0.2.3"}`); f != "" {
		t.Fatal("synthesized Caddy key accepted from input")
	}
	traefik := `{"ClientHost":"198.51.100.4","RequestMethod":"GET","RequestPath":"/","RequestHost":"shop.example","DownstreamStatus":200,"DownstreamContentSize":5000,"StartUTC":"2026-11-10T10:00:04Z","request_User-Agent":"Mozilla/5.0","request_Referer":"https://a.example/"}`
	if r, f := p.Parse(traefik); f != "json" || r.Agent != "Mozilla/5.0" || r.Referer != "https://a.example/" {
		t.Fatalf("Traefik: %q %+v", f, r)
	}
	deep := `{"@timestamp":"2026-11-10T10:00:03Z","a":{"b":{"c":{"d":{"e":{"source":{"ip":"1.2.3.4"}}}}}},"source":{"ip":"198.51.100.10"},"http":{"request":{"method":"GET"}},"url":{"original":"/"}}`
	if r, f := p.Parse(deep); f != "json" || r.IP != "198.51.100.10" {
		t.Fatalf("deep objects: %q %+v", f, r)
	}
}

func TestSyslogWrappedRecords(t *testing.T) {
	const combined = `198.51.100.1 - - [10/Nov/2026:10:00:00 +0000] "GET /a?b=1 HTTP/1.1" 200 5000 "-" "Mozilla/5.0"`
	var p Parser
	for _, prefix := range []string{
		"Nov 10 10:00:00 web01 nginx: ",
		"Nov  9 10:00:00 web01 nginx[812]: ",
		"<134>Nov 10 10:00:00 web-01.example apache2: ",
		"2026-11-10T10:00:00.123456+00:00 web01 httpd[1]: ",
		"<190>2026-11-10T10:00:00Z web01 nginx: ",
		"<134>1 2026-11-10T10:00:00.003Z web01 nginx 812 access - ",
		`<134>1 2026-11-10T10:00:00Z web01 nginx - - [meta sequenceId="1"] `,
	} {
		r, f := p.Parse(prefix + combined)
		if f != "combined" || r.IP != "198.51.100.1" || r.URI() != "/a?b=1" || r.Status != 200 || r.Host != "" || r.Time.Hour() != 10 {
			t.Errorf("%q: %q %+v", prefix, f, r)
		}
	}
	r, f := p.Parse("Nov 10 10:00:00 web01 nginx: shop.example " + combined)
	if f != "combined" || r.Host != "shop.example" {
		t.Errorf("virtual host: %q %+v", f, r)
	}
	r, f = p.Parse(`Nov 10 10:00:00 web01 caddy: {"ts":1762768800.5,"request":{"remote_ip":"192.0.2.3","host":"c.example","method":"GET","uri":"/x"},"status":200}`)
	if f != "json" || r.IP != "192.0.2.3" {
		t.Errorf("JSON in syslog: %q %+v", f, r)
	}
	for _, bad := range []string{"Nov 10 10:00:00 web01 nginx: worker process 812 exited", "Nov 10 10:00:00 web01 nginx " + combined, "<134>1 2026-11-10T10:00:00Z web01"} {
		if _, f := p.Parse(bad); f != "" {
			t.Errorf("accepted %q as %q", bad, f)
		}
	}
}

func TestDelimitedExports(t *testing.T) {
	var p Parser
	if _, f := p.Parse(`"_time","clientip","method","uri","status","bytes","useragent","Client Country"`); f != "header" {
		t.Fatal("Splunk header")
	}
	for _, tc := range []struct{ line, time, uri string }{
		{`2026-11-10T10:00:00.000+0000,198.51.100.1,GET,"/search?q=a,b",200,5000,"Mozilla/5.0 (X11, Linux)",DE`, "2026-11-10T10:00:00Z", "/search?q=a,b"},
		{`2026-11-10 10:00:01 UTC,198.51.100.1,POST,/login,401,12,curl/8,DE`, "2026-11-10T10:00:01Z", "/login"},
		{`2026-11-10 12:00:02 +0200,198.51.100.1,GET,/,200,1,x,DE`, "2026-11-10T10:00:02Z", "/"},
		{`2026-11-10 10:00:03.25,198.51.100.1,GET,/,200,1,x,DE`, "2026-11-10T10:00:03.25Z", "/"},
		{`1762768804123,198.51.100.1,GET,/,200,1,x,DE`, "2025-11-10T10:00:04.123Z", "/"},
	} {
		r, f := p.Parse(tc.line)
		if f != "csv" || r.IP != "198.51.100.1" || r.URI() != tc.uri || r.Time.Format("2006-01-02T15:04:05.999Z") != tc.time {
			t.Errorf("%s: %q %s %+v", tc.line, f, r.Time.Format("2006-01-02T15:04:05.999Z"), r)
		}
	}
	if _, f := p.Parse(`2026-11-10T10:00:00Z,198.51.100.1,GET,/,200`); f != "" {
		t.Error("short row accepted")
	}
	var tsv Parser
	if _, f := tsv.Parse("time\tclient_ip\tmethod\turl\tstatus\tbytes\tuser_agent"); f != "header" {
		t.Fatal("TSV header")
	}
	r, f := tsv.Parse("2026-11-10T10:00:00Z\t198.51.100.2\tGET\t/a,b\t404\t9\tMozilla/5.0 (a, b)")
	if f != "tsv" || r.URI() != "/a,b" || r.Status != 404 || r.Agent != "Mozilla/5.0 (a, b)" {
		t.Fatalf("TSV: %q %+v", f, r)
	}
	// Names without a time, a client or a target are not a header.
	for _, line := range []string{"name,email,phone", "time,method,url,status", "a\tb\tc", `198.51.100.1 - - [10/Nov/2026:10:00:00 +0000] "GET /a,b,c HTTP/1.1" 200 5`} {
		var q Parser
		if _, f := q.Parse(line); f == "header" {
			t.Errorf("%q read as a header", line)
		}
	}
	// Of two names for one field the more specific wins. The same name
	// twice is ambiguous.
	var two Parser
	if _, f := two.Parse("time,timestamp,ip,url"); f != "header" {
		t.Fatal("two time columns refused")
	}
	if r, f := two.Parse("10:00:00,2026-11-10T10:00:00Z,198.51.100.1,/a"); f != "csv" || r.Time.Hour() != 10 {
		t.Errorf("time of day read as the timestamp: %q %+v", f, r)
	}
	var dup Parser
	if _, f := dup.Parse("time,ip,ip,url"); f == "header" {
		t.Error("a repeated column name accepted")
	}
}

// Columns that change what a record means: the address that connected, the
// Azure category, Splunk's own host field and Elastic's two addresses.
func TestDelimitedColumnMeaning(t *testing.T) {
	for _, tc := range []struct {
		name, header, row          string
		ip, forwarded, host, point string
	}{
		{"Front Door", `"TimeGenerated [UTC]","Category","clientIp_s","socketIp_s","httpMethod_s","requestUri_s","httpStatusCode_s","hostName_s"`,
			`"11/10/2026, 10:00:00.000 AM","FrontDoorAccessLog","198.51.100.99","203.0.113.50","GET","https://www.contoso.com:443/admin?x=1","200","www.contoso.com"`,
			"203.0.113.50", "198.51.100.99", "www.contoso.com", "azure-front-door"},
		{"Application Gateway", `"TimeGenerated [UTC]","Category","clientIP_s","httpMethod_s","requestUri_s","requestQuery_s","httpStatus_d","serverStatus_s","host_s"`,
			`"11/10/2026, 10:00:00.000 AM","ApplicationGatewayAccessLog","203.0.113.9","GET","/login","x=1","200","200","www.contoso.com"`,
			"203.0.113.9", "", "www.contoso.com", "azure-app-gateway"},
		{"Splunk", `"_time","clientip","method","uri","status","host","sourcetype"`,
			`"2026-11-10T10:00:00.000+00:00","203.0.113.5","GET","/a?b=1","200","web01","access_combined"`,
			"203.0.113.5", "", "", ""},
		{"Kibana", `"@timestamp","client.ip","source.ip","http.request.method","url.original","url.path","url.query","http.response.status_code","url.domain"`,
			`"2026-11-10T10:00:00.000Z","198.51.100.1","203.0.113.5","GET","/a%2Fb?x=1","/a/b","x=1","200","shop.example"`,
			"203.0.113.5", "", "shop.example", ""},
	} {
		var p Parser
		if _, f := p.Parse(tc.header); f != "header" {
			t.Errorf("%s: header %q", tc.name, f)
			continue
		}
		r, f := p.Parse(tc.row)
		if f != "csv" || r.IP != tc.ip || r.Forwarded != tc.forwarded || r.Host != tc.host || r.Point != tc.point {
			t.Errorf("%s: %q %+v", tc.name, f, r)
		}
		if tc.name == "Application Gateway" && (r.URI() != "/login?x=1" || r.OriginStatus != 200) {
			t.Errorf("%s: %s origin %d", tc.name, r.URI(), r.OriginStatus)
		}
		if tc.name == "Kibana" && r.URI() != "/a%2Fb?x=1" {
			t.Errorf("%s: target %s", tc.name, r.URI())
		}
	}
}

// Elastic, Azure Monitor Logs and Sentinel exports name the same fields
// their own way.
func TestSIEMExports(t *testing.T) {
	for _, tc := range []struct {
		name, header, row, time, method, uri string
		status, origin                       int
	}{
		{"Kibana ECS", `"@timestamp","source.ip","http.request.method","url.original","http.response.status_code","user_agent.original"`,
			`"2026-11-10T10:00:00.000Z","198.51.100.1",GET,"/a?b=1",200,"curl/8"`, "2026-11-10T10:00:00Z", "GET", "/a?b=1", 200, 0},
		{"no method column", `"@timestamp","source.ip","url.full","http.response.status_code"`,
			`"2026-11-10T10:00:00.000Z","198.51.100.1","https://shop.example.com/a?b=1",404`, "2026-11-10T10:00:00Z", "", "/a?b=1", 404, 0},
		{"Log Analytics W3CIISLog", `"TimeGenerated [UTC]","sSiteName","csMethod","csUriStem","csUriQuery","cIP","csUserAgent","scStatus","scBytes"`,
			`"11/10/2026, 12:05:09.120 PM","W3SVC1","POST","/login.aspx","r=1","198.51.100.1","Mozilla/5.0","302","120"`, "2026-11-10T12:05:09.12Z", "POST", "/login.aspx?r=1", 302, 0},
		{"midnight", `"TimeGenerated [UTC]","cIP","csMethod","csUriStem","scStatus"`,
			`"11/10/2026, 12:00:00 AM","198.51.100.1","GET","/","200"`, "2026-11-10T00:00:00Z", "GET", "/", 200, 0},
		{"AzureDiagnostics", `"TimeGenerated [UTC]","clientIP_s","httpMethod_s","requestUri_s","requestQuery_s","httpStatus_d","serverStatus_s"`,
			`"11/10/2026, 1:00:00.000 PM","198.51.100.1","GET","/a","b=1","502","503"`, "2026-11-10T13:00:00Z", "GET", "/a?b=1", 502, 503},
	} {
		var p Parser
		if _, f := p.Parse(tc.header); f != "header" {
			t.Errorf("%s: header not read", tc.name)
			continue
		}
		r, f := p.Parse(tc.row)
		if f != "csv" || r.IP != "198.51.100.1" || r.Method != tc.method || r.URI() != tc.uri || r.Status != tc.status || r.OriginStatus != tc.origin ||
			r.Time.Format("2006-01-02T15:04:05.999Z") != tc.time {
			t.Errorf("%s: %q %s %+v", tc.name, f, r.Time.Format("2006-01-02T15:04:05.999Z"), r)
		}
	}
	// A twelve-hour time is read only from a column that says UTC, and a
	// local time column is no header.
	var plain Parser
	if _, f := plain.Parse(`time,cIP,csMethod,csUriStem,scStatus`); f != "header" {
		t.Fatal("plain header")
	}
	if _, f := plain.Parse(`"11/10/2026, 1:00:00 PM",198.51.100.1,GET,/,200`); f != "" {
		t.Error("twelve-hour time without a zone accepted")
	}
	var local Parser
	if _, f := local.Parse(`"TimeGenerated [Local Time]",cIP,csMethod,csUriStem,scStatus`); f == "header" {
		t.Error("local time column read as a header")
	}
	var agent Parser
	if _, f := agent.Parse(`"TimeGenerated [UTC]",cIP,csUserAgent [UTC],csUriStem`); f == "header" {
		t.Error("[UTC] on a column other than the time accepted")
	}
}
