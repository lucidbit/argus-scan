package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Six requests per layout from six clients. Request 3 is a UNION SQL
// injection answered with 200. Each layout must be read completely and
// must name the injection, as a Combined log would.
func TestCommonExportLayouts(t *testing.T) {
	const sqli = "/products?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--"
	target := func(i int) string {
		if i == 3 {
			return sqli
		}
		return "/"
	}
	rows := func(f func(i int) string) string {
		var b strings.Builder
		for i := 0; i < 6; i++ {
			b.WriteString(f(i) + "\n")
		}
		return b.String()
	}
	j := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	layouts := map[string]struct{ format, body string }{
		"cloudflare.json": {"json", rows(func(i int) string {
			return j(map[string]any{"ClientIP": fmt.Sprintf("198.51.100.%d", i), "ClientRequestHost": "shop.example", "ClientRequestMethod": "GET", "ClientRequestURI": target(i),
				"EdgeResponseStatus": 200, "OriginResponseStatus": 200, "EdgeResponseBytes": 5000, "ClientRequestUserAgent": "Mozilla/5.0", "EdgeStartTimestamp": fmt.Sprintf("2026-11-10T10:00:0%dZ", i), "RayID": fmt.Sprintf("8a%04x", i)})
		})},
		"gcp.json": {"gcp-http", rows(func(i int) string {
			return j(map[string]any{"timestamp": fmt.Sprintf("2026-11-10T10:00:0%dZ", i), "resource": map[string]any{"type": "http_load_balancer"},
				"jsonPayload": map[string]any{"statusDetails": "response_sent_by_backend"},
				"httpRequest": map[string]any{"requestMethod": "GET", "requestUrl": "https://shop.example" + target(i), "status": 200, "responseSize": "5000", "userAgent": "Mozilla/5.0", "remoteIp": fmt.Sprintf("198.51.100.%d", i)}})
		})},
		"frontdoor.json": {"azure-front-door", rows(func(i int) string {
			return j(map[string]any{"time": fmt.Sprintf("2026-11-10T10:00:0%dZ", i), "category": "FrontDoorAccessLog", "properties": map[string]any{"clientIp": fmt.Sprintf("198.51.100.%d", i), "httpMethod": "GET",
				"requestUri": "https://shop.example:443" + target(i), "httpStatusCode": "200", "responseBytes": "5000", "userAgent": "Mozilla/5.0", "hostName": "shop.example"}})
		})},
		"traefik.json": {"json", rows(func(i int) string {
			return j(map[string]any{"ClientHost": fmt.Sprintf("198.51.100.%d", i), "RequestMethod": "GET", "RequestPath": target(i), "RequestHost": "shop.example", "DownstreamStatus": 200,
				"DownstreamContentSize": 5000, "StartUTC": fmt.Sprintf("2026-11-10T10:00:0%dZ", i), "request_User-Agent": "Mozilla/5.0"})
		})},
		"ecs.json": {"json", rows(func(i int) string {
			return j(map[string]any{"@timestamp": fmt.Sprintf("2026-11-10T10:00:0%dZ", i), "source": map[string]any{"ip": fmt.Sprintf("198.51.100.%d", i)},
				"http": map[string]any{"request": map[string]any{"method": "GET"}, "response": map[string]any{"status_code": 200, "body": map[string]any{"bytes": 5000}}},
				"url":  map[string]any{"original": target(i), "domain": "shop.example"}, "user_agent": map[string]any{"original": "Mozilla/5.0"}})
		})},
		"syslog.log": {"combined", rows(func(i int) string {
			return fmt.Sprintf(`Nov 10 10:00:0%d web01 nginx: 198.51.100.%d - - [10/Nov/2026:10:00:0%d +0000] "GET %s HTTP/1.1" 200 5000 "-" "Mozilla/5.0"`, i, i, i, target(i))
		})},
		"export.csv": {"csv", "_time,clientip,method,uri,status,bytes,useragent\n" + rows(func(i int) string {
			return fmt.Sprintf(`2026-11-10T10:00:0%dZ,198.51.100.%d,GET,"%s",200,5000,Mozilla/5.0`, i, i, target(i))
		})},
		"export.tsv": {"tsv", "time\tclient_ip\tmethod\turl\tstatus\tbytes\tuser_agent\n" + rows(func(i int) string {
			return fmt.Sprintf("2026-11-10T10:00:0%dZ\t198.51.100.%d\tGET\t%s\t200\t5000\tMozilla/5.0", i, i, target(i))
		})},
	}
	for name, layout := range layouts {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, name)
			if err := os.WriteFile(path, []byte(layout.body), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, args := range [][]string{{path, "--json"}, {path, "--json", "--format", layout.format}} {
				code, stdout, diag := invoke("", args...)
				var doc struct {
					Read struct {
						Requests int            `json:"requests"`
						Skipped  int            `json:"skipped"`
						Formats  map[string]int `json:"formats"`
					} `json:"read"`
					Triage struct {
						Incidents []struct {
							IP     string `json:"ip"`
							Checks []struct {
								ID string `json:"id"`
							} `json:"checks"`
						} `json:"incidents"`
					} `json:"triage"`
				}
				if code != 2 || json.Unmarshal([]byte(stdout), &doc) != nil {
					t.Fatalf("%v: exit %d %s", args, code, diag)
				}
				if doc.Read.Requests != 6 || doc.Read.Skipped != 0 || doc.Read.Formats[layout.format] != 6 {
					t.Fatalf("%v: read %+v", args, doc.Read)
				}
				found := false
				for _, v := range doc.Triage.Incidents {
					for _, c := range v.Checks {
						found = found || v.IP == "198.51.100.3" && c.ID == "REQUEST-SQLI"
					}
				}
				if !found {
					t.Fatalf("%v: no REQUEST-SQLI for 198.51.100.3: %+v", args, doc.Triage.Incidents)
				}
			}
		})
	}
}
