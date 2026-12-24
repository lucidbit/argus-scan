package logs

import (
	"encoding/csv"
	"strings"

	"github.com/lucidbit/argus-scan/internal/safe"
)

// A fields directive describes a layout, not the system that responded.
// Infer the source from provider-specific columns before interpreting status.
func (p *Parser) header(line string) string {
	name, tail, _ := strings.Cut(line, ":")
	switch strings.ToLower(name) {
	case "#software":
		p.iis = strings.Contains(strings.ToLower(tail), "internet information services")
		p.fields, p.layout = nil, ""
	case "#version":
		p.fields, p.layout = nil, ""
	case "#date", "#remark":
	case "#fields":
		return p.columns(splitColumns(tail), "w3c")
	default:
		key, rest, _ := strings.Cut(line, "\t")
		switch key {
		case "#fields":
			return p.columns(strings.Split(rest, "\t"), "zeek")
		case "#types", "#open", "#close", "#set_separator", "#empty_field", "#unset_field":
		case "#path":
			p.fields, p.layout = nil, ""
			if rest != "http" {
				return ""
			}
		default:
			if line != `#separator \x09` {
				return ""
			}
			p.fields, p.layout = nil, ""
		}
	}
	return "header"
}

func (p *Parser) columns(names []string, layout string) string {
	p.fields, p.layout = nil, ""
	if len(names) == 0 || len(names) > 256 {
		return ""
	}
	seen := make(map[string]bool, len(names))
	cloud := false
	for i, k := range names {
		k = strings.ToLower(k)
		if k == "" || len(k) > 128 || seen[k] {
			return ""
		}
		names[i], seen[k] = k, true
		cloud = cloud || strings.HasPrefix(k, "x-edge-") || k == "x-host-header" || k == "cs(host)"
	}
	switch layout {
	case "w3c":
		// IIS lets an administrator drop cs-method from the site log. Such
		// rows keep their target and count as missing a core field.
		if !seen["date"] || !seen["time"] || !seen["c-ip"] {
			return ""
		}
		httpErr := seen["s-reason"] || seen["s-queuename"]
		if !seen["cs-method"] && (cloud || httpErr) {
			return ""
		}
		switch {
		case cloud:
			if httpErr || seen["cs-host"] || seen["sc-win32-status"] || seen["sc-substatus"] || seen["origin_status"] {
				return ""
			}
			layout = "cloudfront"
		case httpErr:
			if !seen["cs-uri"] {
				return ""
			}
			layout = "iis-httperr"
		case p.iis || seen["sc-win32-status"] || seen["sc-substatus"] || p.required == "iis-w3c":
			layout = "iis-w3c"
		}
		if !httpErr && !seen["cs-uri-stem"] {
			return ""
		}
	case "zeek":
		if !seen["ts"] || !seen["id.orig_h"] || !seen["method"] || !seen["uri"] {
			return ""
		}
	case "pipe":
		if !seen["time"] || !seen["client_ip"] || !seen["method"] || !seen["url"] {
			return ""
		}
	}
	p.fields, p.layout = names, layout
	return "header"
}

// splitColumns splits W3C-style columns on ASCII spaces and tabs only. IIS writes
// other Unicode, including the line and paragraph separators that exploit
// payloads carry, unescaped inside cs-uri-stem. strings.Fields would split
// those values and lose the whole record.
func splitColumns(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '\t' })
}

func (p *Parser) columnRow(line string) (Request, bool) {
	var values []string
	if p.layout == "zeek" || p.layout == "cloudfront" && strings.Contains(line, "\t") {
		values = strings.SplitN(line, "\t", len(p.fields)+1)
	} else {
		values = splitColumns(line)
	}
	if len(values) != len(p.fields) {
		return Request{}, false
	}
	m := make(fields, len(values))
	for i, k := range p.fields {
		m[k] = values[i]
	}
	switch p.layout {
	case "zeek":
		return zeek(m)
	case "cloudfront":
		// A cache hit, miss or error does not establish an origin response.
		// Whitelist columns so aliases cannot introduce synthetic origin fields.
		status := m["sc-status"]
		if status == "000" {
			status = ""
		}
		f := fields{
			"date": m["date"], "time": m["time"], "c-ip": m["c-ip"],
			"method": m["cs-method"], "path": m["cs-uri-stem"],
			"host": m.get("x-host-header", "cs(host)"), "status": status, "bytes": m["sc-bytes"],
			"user_agent": safe.Decode(m["cs(user-agent)"], false), "referer": safe.Decode(m["cs(referer)"], false),
			"request_time": m["time-taken"], "x-forwarded-for": m["x-forwarded-for"],
		}
		if q, present := m["cs-uri-query"]; present {
			f["query"] = q
		}
		r, ok := fromFields(f)
		r.Point = "cloudfront"
		if id := m.get("x-edge-request-id"); id != "" && len(id) <= 128 && !strings.ContainsAny(id, " \r\n\t") {
			r.IDKind, r.RequestID = "cloudfront", safe.Printable(id)
		}
		return r, ok
	case "iis-httperr":
		// HTTP.sys may reject the request before IIS receives it.
		r, ok := fromFields(fields{"date": m["date"], "time": m["time"], "c-ip": m["c-ip"], "s-ip": m["s-ip"], "s-port": m["s-port"],
			"method": m["cs-method"], "uri": m["cs-uri"], "sc-status": m["sc-status"]})
		r.Point = "iis-httperr"
		return r, ok
	}
	// Only IIS-specific fields or an explicit choice establish origin status.
	r, ok := fromFields(m)
	if !ok || r.Point != "" || r.OriginStatus != 0 {
		return Request{}, false
	}
	if p.layout == "iis-w3c" {
		r.Point = "iis"
	} else {
		r.Point = "w3c"
	}
	r.Headers = customHeaders(p.fields, m)
	return r, true
}

// IIS 8.5 and later log chosen request headers as custom fields, named as the
// administrator likes, usually cs(Name) or X-Name. Keep those that no other
// field takes, bounded. Cookies stay out: they carry session secrets.
var standardColumns = map[string]bool{
	"cs(user-agent)": true, "cs(referer)": true, "cs(cookie)": true, "cs(host)": true,
	"cs(x-forwarded-for)": true, "x-forwarded-for": true,
}

func customHeaders(names []string, m fields) string {
	var b strings.Builder
	for _, k := range names {
		v := m[k]
		if standardColumns[k] || v == "" || v == "-" {
			continue
		}
		name, ok := strings.CutPrefix(k, "cs(")
		if ok {
			name, ok = strings.CutSuffix(name, ")")
		} else if strings.HasPrefix(k, "x-") {
			name, ok = k, true
		}
		if !ok || name == "" || strings.ContainsAny(name, ": ") || b.Len()+len(name)+len(v) > 2048 {
			continue
		}
		// IIS writes a space in any field as a plus sign.
		b.WriteString(name + ": " + safe.Printable(strings.ReplaceAll(v, "+", " ")) + "\n")
	}
	return b.String()
}

// Header returns the value of a logged request header, without case.
func (r *Request) Header(name string) (string, bool) {
	for _, line := range strings.Split(r.Headers, "\n") {
		if k, v, ok := strings.Cut(line, ": "); ok && strings.EqualFold(k, name) {
			return v, true
		}
	}
	return "", false
}

// A Zeek uid describes a connection and can recur across HTTP requests.
// Keep it out of the cross-source request-ID index.
func zeek(m fields) (Request, bool) {
	if m.get("remote_addr", "client_ip", "ip", "request.ip", "c-ip", "origin_status", "edge_status", "observation_point") != "" {
		return Request{}, false
	}
	r, ok := fromFields(fields{"ts": m["ts"], "ip": m["id.orig_h"], "method": m["method"],
		"uri": m["uri"], "host": m["host"], "user_agent": m["user_agent"], "referer": m["referrer"],
		"bytes": m["response_body_len"], "status": m["status_code"], "username": m["username"]})
	r.Point = "zeek"
	return r, ok
}

func pipeHeader(line string) bool {
	return strings.HasPrefix(line, `"time"|`) || strings.HasPrefix(line, "time|")
}

// Headerless pipes are opt-in. The last column of this layout is a
// session identifier, which must never be retained as a request ID.
func (p *Parser) parsePipe(line string) (Request, string) {
	header := pipeHeader(line)
	if header {
		p.layout, p.fields = "", nil
	}
	if strings.Count(line, "|") > 256 {
		return Request{}, ""
	}
	rd := csv.NewReader(strings.NewReader(line))
	rd.Comma = '|'
	vals, err := rd.Read()
	if err != nil {
		return Request{}, ""
	}
	if header {
		return Request{}, p.columns(vals, "pipe")
	}
	var m fields
	if p.layout == "pipe" {
		if len(vals) != len(p.fields) {
			return Request{}, ""
		}
		m = make(fields, len(vals))
		for i, k := range p.fields {
			switch k {
			case "time", "client_ip", "method", "host", "url", "status", "bytes", "request_time", "user_agent", "referer", "user", "x_forwarded_for":
				m[k] = vals[i]
			case "waf_action", "edge_action":
				if m["observation_point"] != "" {
					return Request{}, ""
				}
				m[k], m["observation_point"] = vals[i], "edge"
				if k == "waf_action" {
					m["observation_point"] = "waf"
				}
			}
		}
	} else {
		if p.required != "pipe" || len(vals) != 9 {
			return Request{}, ""
		}
		m = fields{"time": vals[0], "ip": vals[1], "method": vals[2], "url": vals[3], "status": vals[4], "bytes": vals[5], "user_agent": vals[6], "waf_action": vals[7], "observation_point": "waf"}
	}
	r, ok := fromFields(m)
	if !ok {
		return Request{}, ""
	}
	r.SourceBytes = len(line)
	return r, "pipe"
}
