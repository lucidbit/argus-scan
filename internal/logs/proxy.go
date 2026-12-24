package logs

import (
	"net/netip"
	"strings"
	"time"
)

func isHAProxy(line string) bool {
	// Inspect only the syslog prefix. A mention in a URL or agent must not
	// change the format chosen for an ordinary Combined record.
	prefix, _, _ := strings.Cut(line[:min(128, len(line))], "[")
	return strings.HasSuffix(prefix, "haproxy")
}

func parseHAProxy(line string) (Request, bool) {
	_, line, ok := strings.Cut(line, "]: ")
	if !ok {
		return Request{}, false
	}
	peer, line := word(line)
	addr, err := netip.ParseAddrPort(peer)
	if err != nil || addr.Addr().Zone() != "" {
		return Request{}, false
	}
	stamp, line := word(line)
	if len(stamp) < 3 || stamp[0] != '[' || stamp[len(stamp)-1] != ']' {
		return Request{}, false
	}
	stamp = stamp[1 : len(stamp)-1]
	// HAProxy's HTTP log format has no time zone. See the UTC input
	// assumption in the format reference.
	t, err := time.Parse("02/Jan/2006:15:04:05", stamp)
	if err != nil || t.Year() == 0 {
		return Request{}, false
	}
	frontend, line := word(line)
	backend, line := word(line)
	timers, line := word(line)
	status, line := word(line)
	size, line := word(line)
	if !strings.Contains(backend, "/") || strings.Count(timers, "/") != 4 {
		return Request{}, false
	}
	for i := 0; i < 5; i++ {
		_, line = word(line)
	}
	// Decline captured headers whose quoting could be mistaken for the request.
	request, tail, ok := quoted(line)
	if !ok || tail != "" {
		return Request{}, false
	}
	if status == "0" || status == "000" {
		status = ""
	}
	if strings.HasPrefix(size, "+") {
		size = ""
	} // early logging, incomplete count
	r, ok := fromFields(fields{"timestamp": t.Format(time.RFC3339Nano), "ip": addr.Addr().String(), "host": frontend,
		"status": status, "bytes": size, "request": request})
	r.Point, r.Precision = "haproxy", precision(stamp)
	r.HostInferred = true // frontend labels are native scopes, not logged hostnames
	return r, ok
}

// ISO custom access layout with virtual host, separate method, timezone,
// elapsed microseconds and a quoted target, referer and user agent.
func parseISO(line string) (Request, bool) {
	var col [13]string
	for i := range col {
		col[i], line = word(line)
	}
	if !protocol.MatchString(col[7]) || len(col[5]) != 5 {
		return Request{}, false
	}
	t, err := time.Parse("2006-01-02 15:04:05 -0700", col[3]+" "+col[4]+" "+col[5])
	if err != nil {
		return Request{}, false
	}
	target, line, ok := quoted(line)
	if !ok {
		return Request{}, false
	}
	ref, line, ok := quoted(line)
	if !ok {
		return Request{}, false
	}
	ua, tail, ok := quoted(line)
	if !ok || tail != "" {
		return Request{}, false
	}
	r, ok := fromFields(fields{"time": t.UTC().Format(time.RFC3339Nano), "ip": col[1], "host": col[0], "user": col[2],
		"method": col[6], "uri": target, "status": col[8], "bytes": col[9], "referer": ref, "user_agent": ua})
	r.Precision = precision(col[4])
	us, valid := number(col[12], 0)
	if valid {
		r.DurationMS = us / 1000
	}
	return r, ok && valid
}
