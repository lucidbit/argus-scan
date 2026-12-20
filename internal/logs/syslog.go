package logs

import (
	"regexp"
	"strings"
)

// A web server that logs through syslog, or a collector that forwards its
// lines, prefixes each access record with a syslog header. The record keeps
// its own timestamp, so the header only has to be recognized and removed:
//
//	Nov 10 10:00:00 web01 nginx: 192.0.2.1 - - [10/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5
//	<134>2026-11-10T10:00:00.123+00:00 web01 httpd[812]: 192.0.2.1 - - [...]
//	<134>1 2026-11-10T10:00:00Z web01 nginx 812 - - 192.0.2.1 - - [...]
//
// The host in the header is the machine that logged the line, not the
// application, so it does not partition scopes.
var (
	bsdSyslog = regexp.MustCompile(`^(?:<[0-9]{1,3}>)?(?:[A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2}:[0-9]{2}|[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]{8,18}(?:Z|[+-][0-9]{2}:?[0-9]{2})) [!-~]{1,255} [A-Za-z0-9_./-]{1,64}(?:\[[0-9]{1,10}\])?: `)
	rfc5424   = regexp.MustCompile(`^<[0-9]{1,3}>1 [!-~]{1,64} [!-~]{1,255} [!-~]{1,48} [!-~]{1,128} [!-~]{1,32} (?:-|(?:\[[^\]]*\])+) (?:\x{FEFF})?`)
)

// unwrapSyslog returns the record after a syslog header.
func unwrapSyslog(line string) (string, bool) {
	// A header starts with a priority, a month or a year.
	if len(line) < 16 || line[0] != '<' && (line[0] < 'A' || line[0] > 'Z') && (line[0] < '0' || line[0] > '9') {
		return "", false
	}
	for _, header := range []*regexp.Regexp{bsdSyslog, rfc5424} {
		if loc := header.FindStringIndex(line); loc != nil {
			rest := strings.TrimLeft(line[loc[1]:], " ")
			return rest, rest != ""
		}
	}
	return "", false
}
