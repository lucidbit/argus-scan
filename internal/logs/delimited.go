package logs

import (
	"encoding/csv"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// SIEM and spreadsheet exports write a header row and one record per line,
// separated by commas or tabs. A header is accepted only when its names
// identify a time, a client address and a request target. Other columns
// are ignored.
var columnNames = func() map[string]string {
	m := map[string]string{}
	for field, names := range map[string][]string{
		"timestamp":       {"_time", "time", "timestamp", "@timestamp", "datetime", "date_time", "event_time", "eventtime", "ts", "time_iso8601", "time_local", "timegenerated"},
		"client_ip":       {"clientip", "client_ip", "c_ip", "cip", "src_ip", "srcip", "source_ip", "source.ip", "client.ip", "remote_addr", "remote_ip", "remoteip", "ip", "client", "client_address", "clientaddress", "src"},
		"method":          {"method", "http_method", "httpmethod", "request_method", "requestmethod", "cs_method", "csmethod", "verb", "http.request.method"},
		"url":             {"uri", "url", "request_uri", "requesturi", "request_url", "requesturl", "url.original", "url.full", "target", "cs_uri"},
		"path":            {"path", "uri_path", "url_path", "url.path", "cs_uri_stem", "csuristem"},
		"query":           {"query", "uri_query", "url_query", "url.query", "query_string", "cs_uri_query", "csuriquery", "requestquery"},
		"status":          {"status", "status_code", "statuscode", "http_status", "httpstatus", "httpstatuscode", "sc_status", "scstatus", "response_code", "http.response.status_code"},
		"bytes":           {"bytes", "bytes_sent", "body_bytes_sent", "response_size", "responsesize", "sc_bytes", "scbytes", "sentbytes", "size", "bytes_out", "response_bytes", "responsebytes", "http.response.body.bytes"},
		"user_agent":      {"useragent", "user_agent", "http_user_agent", "cs_user_agent", "csuseragent", "ua", "agent", "user_agent.original"},
		"referer":         {"referer", "referrer", "http_referer", "cs_referer", "csreferer", "http.request.referrer"},
		"host":            {"host", "hostname", "http_host", "cs_host", "cshost", "vhost", "server_name", "site", "domain", "url.domain"},
		"user":            {"user", "username", "user_name", "remote_user", "cs_username", "csusername", "user.name"},
		"x_forwarded_for": {"x_forwarded_for", "xff", "http_x_forwarded_for", "forwarded_for"},
		"request_time":    {"request_time"},
		"origin_status":   {"origin_status", "backend_status", "server_status", "serverstatus"},
		"request_id":      {"request_id", "requestid", "http_x_request_id"},
	} {
		for _, name := range names {
			m[name] = field
		}
	}
	return m
}()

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
	name = strings.NewReplacer(" ", "_", "-", "_", "(", "_", ")", "").Replace(strings.TrimSpace(name))
	return name, utc
}

// columnField returns the field a normalized column name holds, or "".
func columnField(name string) string {
	if field, ok := columnNames[name]; ok {
		return field
	}
	return columnNames[columnType.ReplaceAllString(name, "")]
}

// delimitedHeader returns the field of each column, or nil.
func delimitedHeader(line string, comma rune) []string {
	if !strings.ContainsRune(line, comma) || len(line) > 8192 {
		return nil
	}
	cols := splitDelimited(line, comma, -1)
	if len(cols) < 3 || len(cols) > 256 {
		return nil
	}
	out := make([]string, len(cols))
	seen := map[string]bool{}
	for i, c := range cols {
		name, utc := normalizeColumn(c)
		if !columnName.MatchString(name) {
			return nil
		}
		field := columnField(name)
		if field != "" && seen[field] {
			return nil
		}
		seen[field], out[i] = true, field
		if utc {
			if field != "timestamp" {
				return nil
			}
			out[i] = utcTimestamp
		}
	}
	if !seen["timestamp"] || !seen["client_ip"] || !seen["url"] && !seen["path"] {
		return nil
	}
	return out
}

func splitDelimited(line string, comma rune, n int) []string {
	if comma == '\t' {
		return strings.Split(line, "\t")
	}
	rd := csv.NewReader(strings.NewReader(line))
	rd.FieldsPerRecord = n
	cols, err := rd.Read()
	if err != nil {
		return nil
	}
	return cols
}

var (
	zoneless = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?$`)
	numeric  = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?: ?UTC| ?[+-][0-9]{4})$`)
	// The Azure portal exports times as month/day/year with AM or PM.
	twelveHour = regexp.MustCompile(`^([0-9]{1,2})/([0-9]{1,2})/([0-9]{4}),? ([0-9]{1,2}):([0-9]{2}):([0-9]{2})(\.[0-9]{1,9})? ([AP])M$`)
)

// exportTime brings the time formats of common exports into RFC 3339.
// A time without a zone is read as UTC, as W3C logs define it. Thirteen
// digits are Unix milliseconds. A month/day/year time with AM or PM is read
// only from a column whose header says UTC.
func exportTime(s string, utc bool) string {
	s = strings.TrimSpace(s)
	if m := twelveHour.FindStringSubmatch(strings.ToUpper(s)); m != nil && utc {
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
	if fields := delimitedHeader(line, comma); fields != nil {
		p.fields = fields
		return Request{}, "header"
	}
	vals := splitDelimited(line, comma, len(p.fields))
	if len(vals) != len(p.fields) {
		return Request{}, ""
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
	if !slices.Contains(p.fields, "method") {
		// An export without the method reads like a W3C log without
		// cs-method: the method stays unknown, and coverage counts the record
		// as incomplete.
		target := m.get("url", "path")
		if target == "" {
			return Request{}, ""
		}
		if q := m["query"]; q != "" && !strings.Contains(target, "?") {
			target += "?" + q
		}
		_, path, query := splitRequest("GET " + target)
		for _, k := range []string{"url", "path", "query"} {
			delete(m, k)
		}
		m["cs-uri-stem"], m["cs-uri-query"] = path, query
	}
	r, ok := fromFields(m)
	if !ok {
		return Request{}, ""
	}
	r.SourceBytes = len(line)
	return r, p.layout
}
