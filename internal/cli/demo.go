package cli

// Synthetic, non-routable example for an installation check on a system
// without access to the original working tree.
const demoLog = `192.0.2.10 - - [15/Dec/2026:09:00:00 +0000] "GET / HTTP/1.1" 200 8192 "-" "Browser"
192.0.2.11 - - [15/Dec/2026:09:01:00 +0000] "GET /audit-i45219.txt HTTP/1.1" 404 90 "-" "authorized security test"
192.0.2.11 - - [15/Dec/2026:09:01:01 +0000] "GET /.env HTTP/1.1" 403 48 "-" "authorized security test"
192.0.2.12 - - [15/Dec/2026:09:02:00 +0000] "GET /audit-i45219.txt HTTP/1.1" 404 90 "-" "TestClient"
192.0.2.12 - - [15/Dec/2026:09:02:15 +0000] "GET /.git/config HTTP/1.1" 200 798 "-" "TestClient"
`

// Each pilot rule has an example. The last record has no origin evidence.
const huntDemo = `{"time":"2026-12-15T09:14:02Z","ip":"192.0.2.21","host":"service.example.test","method":"TRACE","path":"/health","status":200,"bytes":377,"observation_point":"origin","user_agent":"Example Diagnostics"}
{"time":"2026-12-15T09:15:18Z","ip":"192.0.2.21","host":"service.example.test","method":"MOVE","path":"/reports/archive","status":204,"bytes":0,"observation_point":"origin","user_agent":"Example File Client"}
{"time":"2026-12-15T09:16:02Z","ip":"192.0.2.48","host":"service.example.test","method":"GET","path":"/actuator/heapdump","status":200,"bytes":1572864,"observation_point":"origin","user_agent":"Example Diagnostics"}
{"time":"2026-12-15T09:16:43Z","ip":"192.0.2.48","host":"service.example.test","method":"TRACE","path":"/health","status":403,"bytes":320,"observation_point":"edge","edge_action":"block","user_agent":"Example Diagnostics"}
`
