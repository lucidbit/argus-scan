package logs

import (
	"encoding/csv"
	"regexp"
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
		"client_ip":       {"clientip", "client_ip", "c_ip", "src_ip", "srcip", "source_ip", "source.ip", "client.ip", "remote_addr", "remote_ip", "remoteip", "ip", "client", "client_address", "clientaddress", "src"},
		"method":          {"method", "http_method", "httpmethod", "request_method", "requestmethod", "cs_method", "verb"},
		"url":             {"uri", "url", "request_uri", "requesturi", "request_url", "requesturl", "url.original", "target", "cs_uri"},
		"path":            {"path", "uri_path", "url_path", "url.path", "cs_uri_stem"},
		"query":           {"query", "uri_query", "url_query", "url.query", "query_string", "cs_uri_query"},
		"status":          {"status", "status_code", "statuscode", "http_status", "httpstatus", "sc_status", "response_code", "http.response.status_code"},
		"bytes":           {"bytes", "bytes_sent", "body_bytes_sent", "response_size", "responsesize", "sc_bytes", "size", "bytes_out", "response_bytes", "http.response.body.bytes"},
		"user_agent":      {"useragent", "user_agent", "http_user_agent", "cs_user_agent", "ua", "agent", "user_agent.original"},
		"referer":         {"referer", "referrer", "http_referer", "cs_referer", "http.request.referrer"},
		"host":            {"host", "hostname", "http_host", "cs_host", "vhost", "server_name", "site", "domain", "url.domain"},
		"user":            {"user", "username", "user_name", "remote_user", "cs_username", "user.name"},
		"x_forwarded_for": {"x_forwarded_for", "xff", "http_x_forwarded_for", "forwarded_for"},
		"request_time":    {"request_time"},
		"origin_status":   {"origin_status", "backend_status", "server_status"},
		"request_id":      {"request_id", "requestid", "http_x_request_id"},
	} {
		for _, name := range names {
			m[name] = field
		}
	}
	return m
}()

var columnName = regexp.MustCompile(`^[a-z_@][a-z0-9_.@()-]{0,63}$`)

// normalizeColumn folds case, quotes and the separators that exports use
// in names, such as "Client IP" or "cs(User-Agent)".
func normalizeColumn(name string) string {
	name = strings.ToLower(strings.TrimSpace(strings.Trim(strings.TrimSpace(name), `"`)))
	name = strings.NewReplacer(" ", "_", "-", "_", "(", "_", ")", "").Replace(name)
	return name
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
		name := normalizeColumn(c)
		if !columnName.MatchString(name) {
			return nil
		}
		field := columnNames[name]
		if field != "" && seen[field] {
			return nil
		}
		seen[field], out[i] = true, field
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
)

// exportTime brings the time formats of common exports into RFC 3339.
// A time without a zone is read as UTC, as W3C logs define it. Thirteen
// digits are Unix milliseconds.
func exportTime(s string) string {
	s = strings.TrimSpace(s)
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
	for i, field := range p.fields {
		if field != "" {
			m[field] = strings.TrimSpace(vals[i])
		}
	}
	m["timestamp"] = exportTime(m["timestamp"])
	r, ok := fromFields(m)
	if !ok {
		return Request{}, ""
	}
	r.SourceBytes = len(line)
	return r, p.layout
}
