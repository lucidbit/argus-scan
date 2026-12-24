package logs

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// SIEM and spreadsheet exports write a header row and one record per line,
// separated by commas or tabs. A header is accepted only when its names
// identify a time, a client address and a request target. Other columns
// are ignored. Each field lists its names from the most to the least
// specific. When several columns name one field, the most specific wins,
// such as source.ip over client.ip in an Elastic export.
var columnNames = func() map[string]column {
	m := map[string]column{}
	for field, names := range map[string][]string{
		"timestamp":       {"timegenerated", "@timestamp", "_time", "timestamp", "time_iso8601", "datetime", "date_time", "event_time", "eventtime", "time_local", "time", "ts"},
		"peer_ip":         {"socketip", "socket_ip"},
		"client_ip":       {"clientip", "client_ip", "c_ip", "cip", "src_ip", "srcip", "source_ip", "source.ip", "client.ip", "remote_addr", "remote_ip", "remoteip", "client_address", "clientaddress", "ip", "client", "src"},
		"method":          {"http.request.method", "method", "http_method", "httpmethod", "request_method", "requestmethod", "cs_method", "csmethod", "verb"},
		"url":             {"url.original", "originalrequesturiwithargs", "uri", "url", "request_uri", "requesturi", "request_url", "requesturl", "url.full", "target", "cs_uri"},
		"path":            {"url.path", "cs_uri_stem", "csuristem", "path", "uri_path", "url_path"},
		"query":           {"url.query", "cs_uri_query", "csuriquery", "query", "uri_query", "url_query", "query_string", "requestquery"},
		"status":          {"http.response.status_code", "sc_status", "scstatus", "status", "status_code", "statuscode", "http_status", "httpstatus", "httpstatuscode", "response_code"},
		"bytes":           {"http.response.body.bytes", "sc_bytes", "scbytes", "bytes", "bytes_sent", "body_bytes_sent", "response_size", "responsesize", "sentbytes", "bytes_out", "response_bytes", "responsebytes", "size"},
		"user_agent":      {"user_agent.original", "cs_user_agent", "csuseragent", "useragent", "user_agent", "http_user_agent", "ua", "agent"},
		"referer":         {"http.request.referrer", "cs_referer", "csreferer", "referer", "referrer", "http_referer"},
		"host":            {"url.domain", "cs_host", "cshost", "originalhost", "host", "hostname", "http_host", "vhost", "server_name", "site", "domain"},
		"user":            {"user.name", "cs_username", "csusername", "user", "username", "user_name", "remote_user"},
		"x_forwarded_for": {"x_forwarded_for", "xff", "http_x_forwarded_for", "forwarded_for"},
		"request_time":    {"request_time"},
		"origin_status":   {"origin_status", "backend_status", "server_status", "serverstatus"},
		"request_id":      {"request_id", "requestid", "http_x_request_id"},
		"category":        {"category"},
	} {
		for rank, name := range names {
			m[name] = column{field, rank}
		}
	}
	return m
}()

type column struct {
	field string
	rank  int
}

// Splunk adds its own fields to an export. Its host names the machine that
// sent the event, not the application, so it does not partition scopes.
var splunkFields = []string{"_time", "_raw", "sourcetype", "splunk_server", "_indextime"}

// Azure diagnostic categories in a Log Analytics export, and the
// observation points of their records.
var categoryPoints = map[string]string{
	"frontdooraccesslog":          "azure-front-door",
	"azurecdnaccesslog":           "azure-cdn",
	"applicationgatewayaccesslog": "azure-app-gateway",
}

var (
	columnName = regexp.MustCompile(`^[a-z_@][a-z0-9_.@()-]{0,63}$`)
	// Azure Monitor Logs exports add the column type to custom names, such
	// as clientIP_s or httpStatus_d.
	columnType = regexp.MustCompile(`_[sdgbt]$`)
)

// utcTimestamp is a time column whose header says its values are UTC, as
// Azure Monitor Logs writes "TimeGenerated [UTC]".
const utcTimestamp = "timestamp_utc"

// normalizeColumn folds case, quotes and the separators that exports use
// in names, such as "Client IP" or "cs(User-Agent)". It reports a " [UTC]"
// suffix separately.
func normalizeColumn(name string) (string, bool) {
	name = strings.ToLower(strings.TrimSpace(strings.Trim(strings.TrimSpace(name), `"`)))
	name, utc := strings.CutSuffix(name, " [utc]")
	return columnSeparators.Replace(strings.TrimSpace(name)), utc
}

var columnSeparators = strings.NewReplacer(" ", "_", "-", "_", "(", "_", ")", "")

// columnOf returns what a normalized column name holds, if anything.
func columnOf(name string) (column, bool) {
	if c, ok := columnNames[name]; ok {
		return c, true
	}
	c, ok := columnNames[columnType.ReplaceAllString(name, "")]
	return c, ok
}

// delimitedHeader returns the field of each column, or nil.
func delimitedHeader(line string, comma rune) []string {
	if !strings.ContainsRune(line, comma) || len(line) > 8192 {
		return nil
	}
	cols := splitDelimited(line, comma)
	if len(cols) < 3 || len(cols) > 256 {
		return nil
	}
	out := make([]string, len(cols))
	names := make([]string, len(cols))
	best := map[string]int{}
	for i, c := range cols {
		name, utc := normalizeColumn(c)
		if !columnName.MatchString(name) || slices.Contains(names[:i], name) {
			return nil
		}
		names[i] = name
		col, ok := columnOf(name)
		if !ok {
			continue
		}
		if utc && col.field != "timestamp" {
			return nil
		}
		if j, seen := best[col.field]; seen {
			// Keep the more specific of two names for one field.
			if other, _ := columnOf(names[j]); other.rank <= col.rank {
				continue
			}
			out[j] = ""
		}
		best[col.field], out[i] = i, col.field
		if utc {
			out[i] = utcTimestamp
		}
	}
	if j, ok := best["host"]; ok && names[j] == "host" && slices.ContainsFunc(names, func(n string) bool { return slices.Contains(splunkFields, n) }) {
		out[j] = ""
	}
	has := func(field string) bool { _, ok := best[field]; return ok }
	if !has("timestamp") || !has("client_ip") && !has("peer_ip") || !has("url") && !has("path") {
		return nil
	}
	return out
}

// splitDelimited splits one record. Tab-separated exports do not quote.
// Comma-separated fields follow RFC 4180 within the line: a quoted field
// may hold commas and doubled quotes, and a quote elsewhere makes the line
// invalid.
func splitDelimited(line string, comma rune) []string {
	if comma == '\t' {
		return strings.Split(line, "\t")
	}
	var cols []string
	for i := 0; ; {
		if i < len(line) && line[i] == '"' {
			var b strings.Builder
			for i++; ; {
				j := strings.IndexByte(line[i:], '"')
				if j < 0 {
					return nil
				}
				b.WriteString(line[i : i+j])
				i += j + 1
				if i < len(line) && line[i] == '"' {
					b.WriteByte('"')
					i++
					continue
				}
				break
			}
			cols = append(cols, b.String())
			if i == len(line) {
				return cols
			}
			if line[i] != ',' {
				return nil
			}
			i++
			continue
		}
		field, rest, more := strings.Cut(line[i:], ",")
		if strings.IndexByte(field, '"') >= 0 {
			return nil
		}
		cols = append(cols, field)
		if !more {
			return cols
		}
		i = len(line) - len(rest)
	}
}

var (
	zoneless = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?$`)
	numeric  = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?: ?UTC| ?[+-][0-9]{4})$`)
	// The Azure portal exports times as month/day/year with AM or PM.
	twelveHour = regexp.MustCompile(`^([0-9]{1,2})/([0-9]{1,2})/([0-9]{4}),? ([0-9]{1,2}):([0-9]{2}):([0-9]{2})(\.[0-9]{1,9})? ([AP])M$`)
)

// twelveHourUTC matches the portal's time, which is read only from a column
// whose header says UTC.
func twelveHourUTC(s string, utc bool) []string {
	if !utc {
		return nil
	}
	return twelveHour.FindStringSubmatch(strings.ToUpper(s))
}

// exportTime brings the time formats of common exports into RFC 3339.
// A time without a zone is read as UTC, as W3C logs define it. Thirteen
// digits are Unix milliseconds. A month/day/year time with AM or PM is read
// only from a column whose header says UTC.
func exportTime(s string, utc bool) string {
	s = strings.TrimSpace(s)
	if _, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return s
	}
	if m := twelveHourUTC(s, utc); m != nil {
		month, _ := strconv.Atoi(m[1])
		day, _ := strconv.Atoi(m[2])
		hour, _ := strconv.Atoi(m[4])
		if month < 1 || month > 12 || day < 1 || day > 31 || hour < 1 || hour > 12 {
			return s
		}
		if hour == 12 {
			hour = 0
		}
		if m[8] == "P" {
			hour += 12
		}
		return fmt.Sprintf("%s-%02d-%02dT%02d:%s:%s%sZ", m[3], month, day, hour, m[5], m[6], m[7])
	}
	switch {
	case zoneless.MatchString(s):
		return strings.Replace(s, " ", "T", 1) + "Z"
	case numeric.MatchString(s):
		s = strings.Replace(s, " ", "T", 1)
		if zone, ok := strings.CutSuffix(s, "UTC"); ok {
			return strings.TrimSpace(zone) + "Z"
		}
		s = strings.Replace(s, " ", "", 1)
		return s[:len(s)-2] + ":" + s[len(s)-2:]
	case len(s) == 13 && strings.Trim(s, "0123456789") == "":
		ms, _ := strconv.ParseUint(s, 10, 63)
		return strconv.FormatUint(ms/1000, 10) + "." + strconv.FormatUint(ms%1000+1000, 10)[1:]
	}
	return s
}

// parseDelimited reads one record of a headered CSV or TSV layout. A new
// header replaces the columns, as a #Fields directive does.
func (p *Parser) parseDelimited(line string) (Request, string) {
	comma := ','
	if p.layout == "tsv" {
		comma = '\t'
	}
	if r, ok := p.delimitedRecord(splitDelimited(line, comma)); ok {
		r.SourceBytes = len(line)
		return r, p.layout
	}
	if fields := delimitedHeader(line, comma); fields != nil {
		p.fields = fields
		return Request{}, "header"
	}
	return Request{}, ""
}

func (p *Parser) delimitedRecord(vals []string) (Request, bool) {
	if len(vals) != len(p.fields) {
		return Request{}, false
	}
	m := fields{}
	utc := false
	for i, field := range p.fields {
		if field == utcTimestamp {
			field, utc = "timestamp", true
		}
		if field != "" {
			m[field] = strings.TrimSpace(vals[i])
		}
	}
	m["timestamp"] = exportTime(m["timestamp"], utc)
	if point, ok := categoryPoints[strings.ToLower(m["category"])]; ok {
		m["observation_point"] = point
	}
	if peer := m["peer_ip"]; peer != "" {
		// The socket address connected. A different client address, such
		// as Front Door's clientIp, came from X-Forwarded-For.
		if claimed := m["client_ip"]; claimed != "" && claimed != peer && m["x_forwarded_for"] == "" {
			m["x_forwarded_for"] = claimed
		}
		m["client_ip"] = peer
	}
	if m["url"] != "" {
		// The original target is the record. A separate path can be decoded.
		delete(m, "path")
	}
	if !slices.Contains(p.fields, "method") {
		// An export without the method reads like a W3C log without
		// cs-method: the method stays unknown, and coverage counts the record
		// as incomplete.
		target := m.get("url", "path")
		if target == "" {
			return Request{}, false
		}
		if q := m["query"]; q != "" && !strings.Contains(target, "?") {
			target += "?" + q
		}
		complete := m.get("url") != "" || strings.Contains(m["path"], "?")
		_, path, query := splitRequest("GET " + target)
		for _, k := range []string{"url", "path", "query"} {
			delete(m, k)
		}
		m["cs-uri-stem"], m["cs-uri-query"] = path, query
		if !slices.Contains(p.fields, "query") && !complete {
			delete(m, "cs-uri-query")
		}
		r, ok := fromFields(m)
		if complete {
			r.TargetUnknown = false
			r.TrailingQuestion = query == "" && strings.HasSuffix(target, "?")
		}
		return r, ok
	}
	return fromFields(m)
}
