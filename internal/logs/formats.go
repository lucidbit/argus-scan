package logs

import (
	"encoding/json"
	"io"
	"math"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/lucidbit/argus-scan/internal/safe"
)

// Parser owns the column layout for exactly one input. A new #Fields
// directive replaces the old layout, even when the new one is unusable.
type Parser struct {
	fields   []string
	layout   string
	required string
	iis      bool
}

func (p *Parser) Parse(line string) (Request, string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return Request{}, ""
	}
	var r Request
	var ok bool
	var format string
	switch {
	case line[0] == '#':
		return Request{}, p.header(line)
	case line[0] == '{':
		r, format = parseJSON(line)
		ok = format != ""
	case p.layout == "pipe" || p.required == "pipe" || pipeHeader(line):
		return p.parsePipe(line)
	case len(p.fields) > 0:
		r, ok = p.columnRow(line)
		format = p.layout
	case strings.HasPrefix(line, "http ") || strings.HasPrefix(line, "https ") || strings.HasPrefix(line, "h2 ") || strings.HasPrefix(line, "wss ") || strings.HasPrefix(line, "ws "):
		format = "alb"
		if p.required == "nginx-proxy" {
			format = p.required
		}
		r, ok = parseBalancer(line, format)
	case len(line) > 19 && line[4] == '-' && line[7] == '-' && line[10] == 'T':
		format = "aws-elb"
		r, ok = parseBalancer(line, format)
	case isHAProxy(line):
		r, ok = parseHAProxy(line)
		format = "haproxy"
	default:
		r, ok = Parse(line)
		if !ok {
			host, rest := word(line)
			if !strings.ContainsAny(host, ".:") || len(host) > 255 {
				return Request{}, ""
			}
			r, ok = Parse(rest)
			if !ok {
				r, ok = parseISO(line)
				if !ok {
					return Request{}, ""
				}
				r.SourceBytes = len(line)
				return r, "iso-custom"
			}
			r.Host = strings.ToLower(safe.Printable(host))
		}
		format = "common"
		if r.Agent != "" || r.Referer != "" {
			format = "combined"
		}
	}
	if !ok {
		return Request{}, ""
	}
	r.SourceBytes = len(line)
	return r, format
}

type fields map[string]string

func (f fields) get(keys ...string) string {
	for _, k := range keys {
		if v := f[k]; v != "" && v != "-" {
			return v
		}
	}
	return ""
}

func parseJSON(line string) (Request, string) {
	// Decode in input order. Duplicate mappings must not be resolved by
	// last-write-wins or the randomized iteration order of a map.
	decoder := json.NewDecoder(strings.NewReader(line))
	if first, err := decoder.Token(); err != nil || first != json.Delim('{') {
		return Request{}, ""
	}
	seen := map[string]bool{}
	m := fields{}
	for decoder.More() {
		key, err := decoder.Token()
		k, ok := key.(string)
		if err != nil || !ok || seen[k] || len(seen) >= 256 || strings.HasPrefix(k, "request.") {
			return Request{}, ""
		}
		seen[k] = true
		var v json.RawMessage
		if decoder.Decode(&v) != nil {
			return Request{}, ""
		}
		if len(v) == 0 || string(v) == "null" {
			continue
		}
		switch v[0] {
		case '"':
			var s string
			if json.Unmarshal(v, &s) == nil {
				m[k] = s
			}
		case '{':
			// Caddy puts client and request fields in a nested object.
			if k != "request" {
				continue
			}
			var req struct {
				IP      string              `json:"remote_ip"`
				Host    string              `json:"host"`
				Method  string              `json:"method"`
				URI     string              `json:"uri"`
				Headers map[string][]string `json:"headers"`
			}
			if json.Unmarshal(v, &req) != nil {
				return Request{}, ""
			}
			m["request.ip"], m["request.host"], m["request.method"], m["request.uri"] = req.IP, req.Host, req.Method, req.URI
			for _, key := range []string{"User-Agent", "Referer", "X-Forwarded-For"} {
				if h := req.Headers[key]; len(h) > 0 {
					m["request."+key] = h[0]
				}
			}
		case '[':
		default:
			m[k] = string(v)
		}
	}
	if _, err := decoder.Token(); err != nil {
		return Request{}, ""
	}
	if _, err := decoder.Token(); err != io.EOF {
		return Request{}, ""
	}
	if _, ok := seen["id.orig_h"]; ok {
		r, ok := zeek(m)
		if !ok {
			return Request{}, ""
		}
		return r, "zeek-json"
	}
	r, ok := fromFields(m)
	if !ok {
		return Request{}, ""
	}
	return r, "json"
}

func timestamp(s string) (time.Time, bool) {
	if len(s) == 17 && s[16] == 'Z' && s[13] == ':' {
		s = s[:16] + ":00Z"
	}
	if len(s) >= 19 && s[4] == '-' {
		t, err := time.Parse(time.RFC3339Nano, s)
		t = t.UTC()
		return t, err == nil && t.Year() > 0 && t.Year() <= 9999
	}
	if strings.Contains(s, "/") {
		return parseTime(s)
	}
	// Avoid float rounding across a second boundary on Unix timestamps.
	seconds, frac, decimal := strings.Cut(s, ".")
	sec, err := strconv.ParseUint(seconds, 10, 63)
	if err != nil || sec >= 253402300800 || decimal && (frac == "" || len(frac) > 9) {
		return time.Time{}, false
	}
	ns, err := strconv.ParseUint(frac+"000000000"[:9-len(frac)], 10, 32)
	return time.Unix(int64(sec), int64(ns)).UTC(), err == nil
}

func number(value string, missing int64) (int64, bool) {
	if value == "" || value == "-" {
		return missing, true
	}
	n, err := strconv.ParseUint(value, 10, 63)
	return int64(n), err == nil
}

func durationMS(value string) int64 {
	seconds, err := strconv.ParseFloat(value, 64)
	if err != nil || !(seconds > 0 && seconds <= 86400) {
		return 0
	}
	return int64(math.Round(seconds * 1000))
}

// Multiple fields may name the same status. Check every supplied value
// before assigning a meaning to it. Some providers log zero for an
// unavailable upstream result.
func (m fields) status(keys ...string) (int, bool) {
	status := 0
	for _, key := range keys {
		raw := m[key]
		if raw == "" || raw == "-" {
			continue
		}
		n, err := strconv.ParseUint(raw, 10, 16)
		if err != nil || n != 0 && (n < 100 || n > 599) {
			return 0, false
		}
		if n == 0 {
			continue
		}
		if status != 0 && status != int(n) {
			return 0, false
		}
		status = int(n)
	}
	return status, true
}

// An action describes one control. Distinct edge and WAF fields may
// describe different controls, even when their values happen to agree.
func (m fields) edgeAction() (string, bool) {
	if m.get("waf_action") != "" && m.get("edge_action") != "" {
		return "", false
	}
	var result string
	for _, name := range []string{"edge_action", "waf_action", "SecurityAction", "WAFAction"} {
		value := action(m[name])
		if value == "" {
			continue
		}
		if result != "" && value != result {
			return "", false
		}
		result = value
	}
	return result, true
}

func fromFields(m fields) (Request, bool) {
	var r Request
	stamp := m.get("time_iso8601", "@timestamp", "timestamp", "ts", "time_local", "time", "EdgeStartTimestamp", "StartUTC")
	if m["date"] != "" {
		stamp = m["date"] + "T" + m["time"] + "Z"
	}
	if stamp == m["EdgeStartTimestamp"] && len(stamp) == 19 && !strings.ContainsAny(stamp, "-:") {
		stamp = stamp[:10] + "." + stamp[10:]
	}
	t, ok := timestamp(stamp)
	if !ok {
		return r, false
	}
	r.Time = t
	r.Precision = precision(stamp)
	addr := m.get("c-ip", "remote_addr", "remote_ip", "request.ip", "client_ip", "ip", "ClientIP", "ClientHost", "source.ip")
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		addr = ap.Addr().String()
	}
	a, err := netip.ParseAddr(addr)
	if err != nil || a.Zone() != "" {
		return r, false
	}
	r.IP = a.Unmap().String()
	r.Point = strings.ToLower(m.get("observation_point"))
	r.EdgeAction, ok = m.edgeAction()
	if !ok {
		return r, false
	}
	if r.Point == "" && r.EdgeAction != "" {
		r.Point = "edge"
		if m.get("waf_action") != "" {
			r.Point = "waf"
		}
	}
	r.IDKind, r.RequestID = identifier(m)
	if r.Point == "" && m.get("edge_status", "EdgeResponseStatus") != "" {
		r.Point = "edge"
	}
	r.Host = strings.ToLower(m.get("cs-host", "host", "http_host", "server_name", "request.host", "ClientRequestHost", "RequestHost"))
	if r.Host == "" && m["s-ip"] != "" {
		r.Host = m.get("s-ip")
		if m.get("s-port") != "" {
			r.Host += ":" + m["s-port"]
		}
	}
	if len(r.Host) > 255 || len(r.Point) > 40 || strings.ContainsAny(r.Point+r.Host, "| \t\r\n") {
		return r, false
	}
	r.Host, r.Point = safe.Printable(r.Host), safe.Printable(r.Point)
	target := m.get("cs-uri-stem", "request_uri", "uri", "path", "url", "request.uri", "ClientRequestURI", "RequestPath", "url.original")
	method := m.get("cs-method", "request_method", "method", "request.method", "ClientRequestMethod", "RequestMethod", "http.request.method")
	if s := m.get("request"); s != "" {
		r.Method, r.Path, r.Query = splitRequest(safe.Printable(s))
		if method != "" && !strings.EqualFold(r.Method, method) || target != "" && r.URI() != target {
			return r, false
		}
	} else if _, logged := m["cs-method"]; !logged && m.get("cs-uri-stem") != "" && strings.HasPrefix(m["cs-uri-stem"], "/") {
		// A W3C site log without the method column. The method stays
		// unknown and coverage counts the record as incomplete.
		r.Path = safe.Printable(m["cs-uri-stem"])
	} else {
		if !methodName.MatchString(method) || target == "" {
			return r, false
		}
		r.Method, r.Path, r.Query = splitRequest(method + " " + safe.Printable(target))
		// W3C logs the query in cs-uri-query, so cs-uri-stem is a path even
		// when it contains a question mark. An ANSI-encoded IIS log writes one
		// for each character its code page lacks, such as U+2028.
		if stem := m.get("cs-uri-stem"); stem == target && r.Method != "" && strings.HasPrefix(stem, "/") {
			r.Path, r.Query = safe.Printable(stem), ""
		}
	}
	if _, logged := m["cs-method"]; logged && r.Method == "" || r.Path == "" {
		return r, false
	}
	if q := m.get("cs-uri-query", "query_string", "args", "query"); r.Query == "" {
		r.Query = safe.Printable(q)
	} else if q != "" && safe.Printable(q) != r.Query {
		return r, false
	}
	observed, ok := m.status("sc-status", "edge_status", "EdgeResponseStatus", "status", "status_code", "DownstreamStatus", "http.response.status_code")
	if !ok {
		return r, false
	}
	upstream, ok := m.status("origin_status", "OriginResponseStatus", "OriginStatus", "application_status")
	if !ok {
		return r, false
	}
	if r.AtOrigin() {
		if r.EdgeAction != "" || m.get("edge_status", "EdgeResponseStatus", "DownstreamStatus") != "" {
			return r, false
		}
		if observed != 0 && upstream != 0 && observed != upstream {
			return r, false
		}
		observed = max(observed, upstream)
	}
	if observed == 0 {
		observed = -1
	}
	r.Status, r.OriginStatus = observed, upstream
	if v, err := strconv.ParseInt(m.get("sc-win32-status"), 10, 64); err == nil && v > 0 && v <= 1<<32 {
		r.Win32Status = v
	}
	r.Size, ok = number(m.get("sc-bytes", "body_bytes_sent", "bytes_sent", "size", "bytes", "response_size", "EdgeResponseBytes", "DownstreamContentSize", "http.response.body.bytes"), -1)
	if !ok {
		return r, false
	}
	r.Agent = safe.Printable(m.get("cs(user-agent)", "http_user_agent", "user_agent", "user-agent", "request.User-Agent", "ClientRequestUserAgent", "user_agent.original"))
	r.Referer = safe.Printable(m.get("cs(referer)", "http_referer", "referer", "request.Referer", "ClientRequestReferer"))
	if m["cs-method"] != "" {
		r.Agent = strings.ReplaceAll(r.Agent, "+", " ")
		r.DurationMS, _ = number(m.get("time-taken"), 0)
	} else {
		r.DurationMS = durationMS(m.get("request_time", "duration"))
	}
	r.User = safe.Printable(m.get("cs-username", "remote_user", "user", "username"))
	r.Forwarded = safe.Printable(m.get("x-forwarded-for", "cs(x-forwarded-for)", "http_x_forwarded_for", "x_forwarded_for", "request.X-Forwarded-For"))
	return r, true
}

// Keep the load balancer's status separate from the target status. No
// assumption about the contents of a response follows from either.
func parseBalancer(line, format string) (Request, bool) {
	r := Request{Point: format}
	var f [12]string
	start := 0
	switch format {
	case "aws-elb":
		start = 1
	case "nginx-proxy":
		r.Point = "reverse-proxy"
	}
	for i := start; i < len(f); i++ {
		f[i], line = word(line)
	}
	addr, err := netip.ParseAddrPort(f[3])
	if err != nil || addr.Addr().Zone() != "" {
		return r, false
	}
	r.IP = addr.Addr().Unmap().String()
	t, ok := timestamp(f[1])
	if !ok {
		return r, false
	}
	r.Time = t
	r.Precision = precision(f[1])
	s, ok := number(f[8], -1)
	if !ok || s != -1 && (s < 100 || s > 599) {
		return r, false
	}
	r.Status = int(s)
	origin, yes := number(f[9], 0)
	if !yes || origin != 0 && (origin < 100 || origin > 599) {
		return r, false
	}
	r.OriginStatus = int(origin)
	r.Size, ok = number(f[11], -1)
	if !ok {
		return r, false
	}
	r.DurationMS = durationMS(f[6])
	line1, rest, ok := quoted(line)
	if !ok {
		return r, false
	}
	r.Agent, rest, ok = quoted(rest)
	if !ok {
		return r, false
	}
	if format == "alb" {
		// The quoted trace identifier follows cipher, protocol and target group.
		for i := 0; i < 3; i++ {
			_, rest = word(rest)
		}
		if trace, _, ok := quoted(rest); ok {
			r.IDKind, r.RequestID = identifier(fields{"trace_id": trace})
		}
	}
	r.Method, r.Path, r.Query = splitRequest(line1)
	if r.Method == "" {
		return r, false
	}
	_, tail := word(line1)
	target, _ := word(tail)
	// Only an absolute target carries an application host in the proxy layout.
	// Its provider and trace columns have no defined AWS semantics.
	if u, err := url.Parse(target); err == nil && u.IsAbs() && u.Host != "" {
		r.Host = strings.ToLower(u.Host)
	} else if format != "nginx-proxy" {
		r.Host = safe.Printable(f[2])
	}
	return r, len(r.Host) <= 255
}
