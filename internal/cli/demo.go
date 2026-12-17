package cli

// Synthetic, non-routable example for an installation check on a system
// without access to the original working tree.
const demoLog = `192.0.2.10 - - [15/Dec/2026:09:00:00 +0000] "GET / HTTP/1.1" 200 8192 "-" "Browser"
192.0.2.11 - - [15/Dec/2026:09:01:00 +0000] "GET /audit-i45219.txt HTTP/1.1" 404 90 "-" "authorized security test"
192.0.2.11 - - [15/Dec/2026:09:01:01 +0000] "GET /.env HTTP/1.1" 403 48 "-" "authorized security test"
192.0.2.12 - - [15/Dec/2026:09:02:00 +0000] "GET /audit-i45219.txt HTTP/1.1" 404 90 "-" "TestClient"
192.0.2.12 - - [15/Dec/2026:09:02:15 +0000] "GET /.git/config HTTP/1.1" 200 798 "-" "TestClient"
`
