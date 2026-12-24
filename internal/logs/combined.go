// Package logs reads Common and Combined web access records. A missing
// status or byte count is -1, distinct from an observed zero-byte response.
package logs

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/lucidbit/argus-scan/internal/safe"
)

type Request struct {
	Time                          time.Time
	IP, Method, Path, Query       string
	Peer                          string // original peer when normalization or trusted forwarding changes the client
	RequestID, IDKind, EdgeAction string
	Precision                     string
	Offset                        int64              // decompressed byte offset, including any BOM
	Edge                          *EdgeObservation   // only set after sorting and an unambiguous cross-source join
	LinkedOrigin                  *OriginObservation // only when the edge is the primary observation
	Status                        int
	Size                          int64
	Referer, Agent, User          string
	File                          string
	Host, Point, Forwarded        string // forwarded chain as logged
	// Headers holds request headers that an IIS custom field logged and no
	// other field takes, one "name: value" per line, such as "x-cmd: whoami".
	Headers string
	// Win32Status is the IIS sc-win32-status, zero when absent. With the
	// status it can tell how ASP.NET refused a request.
	Win32Status      int64
	DurationMS       int64
	OriginStatus     int    // ALB or edge log only, zero when absent
	Scope            string // immutable application and observation point partition
	CatchAll         bool
	CatchUnknown     bool // assigned after sorting when the baseline could not classify this response
	QueryUnknown     bool // path-only column without a logged query
	TargetUnknown    bool // empty split query cannot distinguish "/path" from "/path?"
	TrailingQuestion bool // explicit empty query separator in the original target
	HostInferred     bool // fallback label, not a logged application host
	Line             int
	FileNumber       int
	InputOrder       int // request number across the complete input, before sorting
	SourceBytes      int // include any retained, unparsed tail in memory estimates
}

func (r Request) URI() string {
	if r.Query == "" {
		return r.Path
	}
	return r.Path + "?" + r.Query
}

func (r Request) Where() string    { return r.File + ":" + strconv.Itoa(r.Line) }
func (r Request) HasReferer() bool { return r.Referer != "" && r.Referer != "-" }
func (r Request) Client() string {
	if r.Agent == "" {
		return "-"
	}
	return r.Agent
}

func Local(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && !a.Is4In6() && (a.IsPrivate() || a.IsLoopback())
}

func parseTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	layout := "2/Jan/2006:15:04:05"
	if len(s) >= 5 && (s[len(s)-5] == '+' || s[len(s)-5] == '-') {
		off := s[len(s)-5:]
		if off[1:3] > "23" || off[3:] > "59" {
			return time.Time{}, false
		}
		s = strings.TrimSpace(s[:len(s)-5]) + off
		layout += "-0700"
	}
	t, err := time.Parse(layout, s)
	t = t.UTC()
	return t, err == nil && t.Year() > 0 && t.Year() <= 9999
}

// quoted accepts the backslash escapes used by nginx and Apache, leaving
// sequences such as \xNN untouched. A trailing escape is an incomplete field.
func quoted(s string) (v, rest string, ok bool) {
	if len(s) == 0 || s[0] != '"' {
		return "", "", false
	}
	escaped := false
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
			escaped = true
		case '"':
			v = s[1:i]
			if escaped {
				v = strings.ReplaceAll(strings.ReplaceAll(v, `\"`, `"`), `\\`, `\`)
			}
			return safe.Printable(v), strings.TrimLeft(s[i+1:], " "), true
		}
	}
	return "", "", false
}

var methodName = regexp.MustCompile(`^[A-Za-z_-]{1,20}$`)

// ValidMethod reports whether a method can be represented by the parser.
func ValidMethod(s string) bool { return methodName.MatchString(s) }

var protocol = regexp.MustCompile(`^HTTP/[\d.]+$`)

func splitRequest(s string) (method, path, query string) {
	m, tail, ok := strings.Cut(s, " ")
	target, proto, hasProto := strings.Cut(tail, " ")
	if !ok || target == "" || (m != "GET" && m != "POST" && !methodName.MatchString(m)) || hasProto && proto != "HTTP/1.1" && !protocol.MatchString(proto) {
		return "", s, ""
	}
	// Strip the authority of an absolute request target without parsing the
	// untrusted host or rewriting escapes in the path.
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		_, target, _ = strings.Cut(target, "://")
		target, _, _ = strings.Cut(target, "#")
		i := strings.IndexAny(target, "/?")
		if i < 0 {
			target = "/"
		} else {
			target = target[i:]
		}
	}
	path, query, _ = strings.Cut(target, "?")
	if path == "" && strings.Contains(tail, "://") {
		path = "/"
	}
	return strings.ToUpper(m), path, query
}

func word(s string) (string, string) {
	v, tail, _ := strings.Cut(s, " ")
	return v, strings.TrimLeft(tail, " ")
}

// Parse never applies a forwarded address or follows a URL. Extra fields
// after the standard layout are ignored.
func Parse(line string) (Request, bool) {
	var r Request
	line = strings.ToValidUTF8(line, "\uFFFD")
	r.SourceBytes = len(line)
	ip, line := word(line)
	ident, line := word(line)
	user, line := word(line)
	if ip == "" || ident == "" || user == "" || !strings.HasPrefix(line, "[") {
		return r, false
	}
	stamp, line, ok := strings.Cut(line[1:], "] ")
	if !ok {
		return r, false
	}
	r.Precision = precision(stamp)
	r.Time, ok = parseTime(stamp)
	if !ok {
		return r, false
	}
	request, line, ok := quoted(line)
	if !ok {
		return r, false
	}
	status, line := word(line)
	size, line := word(line)
	r.Status = -1
	r.Size = -1
	if status != "-" {
		v, err := strconv.ParseUint(status, 10, 16)
		if len(status) != 3 || err != nil || v != 0 && (v < 100 || v > 599) {
			return r, false
		}
		if v != 0 {
			r.Status = int(v)
		}
	}
	if size != "-" {
		v, err := strconv.ParseUint(size, 10, 63)
		if err != nil {
			return r, false
		}
		r.Size = int64(v)
	}
	r.IP = safe.Printable(ip)
	if strings.Contains(ip, ":") {
		if addr, err := netip.ParseAddr(ip); err == nil && addr.Zone() == "" {
			if canonical := addr.Unmap().String(); canonical != r.IP {
				r.Peer, r.IP = r.IP, canonical
			}
		}
	}
	if user != "-" {
		r.User = safe.Printable(user)
	}
	r.Method, r.Path, r.Query = splitRequest(request)
	r.TrailingQuestion = emptyQueryMark(request, r.Query)
	if r.Method == "" {
		r.QueryUnknown = true
		r.TargetUnknown = true
	}
	if ref, line, ok := quoted(line); ok {
		if ua, _, ok := quoted(line); ok {
			r.Referer, r.Agent = ref, ua
		}
	}
	return r, true
}
