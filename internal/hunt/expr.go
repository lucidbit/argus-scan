package hunt

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/lucidbit/argus-scan/internal/logs"
)

type verdict uint8

const (
	miss verdict = iota
	match
	unknown
)

func (v verdict) String() string { return [...]string{"miss", "match", "unknown"}[v] }

type field uint8

const (
	method field = iota
	host
	path
	query
	target
	agent
	referer
	parameter
	point
	action
	status
	bodySize
	edgeStatus
	edgeBytes
	originStatus
	originBytes
	upstreamStatus
	catchAll
)

var fields = [...]string{"method", "host", "path", "query", "target", "agent", "referer", "parameter", "point", "edge.action", "status", "bytes", "edge.status", "edge.bytes", "origin.status", "origin.bytes", "upstream.status", "catch_all"}

type mask uint32

func bit(f field) mask { return 1 << f }
func (m mask) names() []string {
	var names []string
	for i, name := range fields {
		if m&bit(field(i)) != 0 {
			names = append(names, name)
		}
	}
	return names
}

type expr struct {
	op         string
	nodes      []*expr
	field      field
	name, text string
	min, max   int64
}

func (e *expr) fields() mask {
	if len(e.nodes) == 0 {
		return bit(e.field)
	}
	var out mask
	for _, n := range e.nodes {
		out |= n.fields()
	}
	return out
}

// Never admit a branch that can match solely on a missing exclusion or
// a status code shared by most requests.
func (e *expr) constrained() bool {
	switch e.op {
	case "not":
		return false
	case "any":
		return !slices.ContainsFunc(e.nodes, func(x *expr) bool { return !x.constrained() })
	case "all":
		return slices.ContainsFunc(e.nodes, (*expr).constrained)
	default:
		return e.field <= parameter
	}
}

func validAction(s string) bool { return s == "block" || s == "allow" || s == "challenge" }

func compile(raw any, depth int, left *int) (*expr, error) {
	*left--
	if depth > 16 || *left < 0 {
		return nil, errors.New("expression exceeds 16 levels or 256 nodes")
	}
	m, ok := raw.(map[string]any)
	if !ok || len(m) != 1 {
		return nil, errors.New("expected one operator or field per condition")
	}
	var key string
	var value any
	for key, value = range m {
	}
	e := &expr{op: key}
	switch key {
	case "not", "all", "any":
		children, ok := value.([]any)
		if key == "not" {
			children = []any{value}
		} else if !ok || len(children) == 0 {
			return nil, fmt.Errorf("%s requires a nonempty array", key)
		}
		for i, v := range children {
			n, err := compile(v, depth+1, left)
			if err != nil {
				return nil, fmt.Errorf("%s[%d]: %w", key, i, err)
			}
			e.nodes = append(e.nodes, n)
		}
		return e, nil
	}
	idx := slices.Index(fields[:], key)
	if idx < 0 {
		return nil, fmt.Errorf("unknown field %q", key)
	}
	e.field = field(idx)
	e.op = "equals"
	if e.field == catchAll {
		b, ok := value.(bool)
		if !ok {
			return nil, errors.New("catch_all requires true or false")
		}
		if b {
			e.min = 1
		}
		return e, nil
	}
	if e.field == parameter {
		p, ok := value.(map[string]any)
		name, _ := p["name"].(string)
		if !ok || len(p) != 2 || name == "" || len(name) > 128 || strings.ContainsAny(name, "&=") {
			return nil, errors.New("parameter needs a name and equals")
		}
		e.name = name
		value = p["equals"]
	} else if op, isObj := value.(map[string]any); isObj {
		if len(op) != 1 {
			return nil, fmt.Errorf("%s expects one comparison", key)
		}
		for e.op, value = range op {
		}
	}
	if e.field >= status {
		vals := []any{value}
		switch e.op {
		case "between":
			vals, _ = value.([]any)
			if len(vals) != 2 {
				return nil, fmt.Errorf("%s between requires two integers", key)
			}
		case "equals", "gte":
		default:
			return nil, fmt.Errorf("unsupported numeric comparison %q", e.op)
		}
		for _, v := range vals {
			n, ok := v.(json.Number)
			x, err := n.Int64()
			size := e.field == bodySize || e.field == edgeBytes || e.field == originBytes
			if !ok || err != nil || x < 0 || !size && (x < 100 || x > 599) {
				return nil, fmt.Errorf("invalid %s integer", key)
			}
			e.min, e.max = e.max, x
		}
		if len(vals) == 1 {
			e.min = e.max
		}
		if e.op == "gte" {
			e.max = math.MaxInt64
		}
		if e.min > e.max {
			return nil, errors.New("reversed comparison range")
		}
		return e, nil
	}
	switch e.op {
	case "equals":
	case "contains", "startswith", "endswith":
		if e.field == action || e.field == point {
			return nil, fmt.Errorf("%s requires exact comparison", key)
		}
	default:
		return nil, fmt.Errorf("unsupported comparison %q", e.op)
	}
	s, ok := value.(string)
	if !ok || len(s) > 2048 || strings.TrimSpace(s) == "" || strings.Trim(s, "*?") == "" {
		return nil, fmt.Errorf("expected a specific string for %s", key)
	}
	if e.field == action && !validAction(s) {
		return nil, errors.New("edge.action expects block, allow or challenge")
	}
	if e.field == method {
		s = strings.ToUpper(s)
	}
	if e.field == host {
		s = strings.ToLower(s)
	}
	e.text = s
	return e, nil
}

type Step struct {
	Field  string `json:"field"`
	Test   string `json:"test"`
	Result string `json:"result"`
	// Description presents the comparison in the terminal. Keep Test stable
	// for JSON consumers and never quote a request's values.
	Description string `json:"-"`
}

func (e *expr) description(test string) string {
	if len(e.nodes) > 0 {
		return test
	}
	switch {
	case e.field == catchAll:
		return fmt.Sprintf("is %t", e.min == 1)
	case e.field >= status:
		switch e.op {
		case "gte":
			return fmt.Sprintf("at least %d", e.min)
		case "between":
			return fmt.Sprintf("between %d and %d", e.min, e.max)
		default:
			return fmt.Sprintf("equals %d", e.min)
		}
	case e.field == action || e.field == method && e.op == "equals" && logs.ValidMethod(e.text):
		return "equals " + e.text
	}
	switch test {
	case "equals":
		return "exact comparison"
	case "startswith":
		return "prefix comparison"
	case "endswith":
		return "suffix comparison"
	case "contains":
		return "substring comparison"
	}
	return test
}

type evaluation struct {
	value          verdict
	proof, missing mask
	outside        bool
}

func (e *expr) eval(v *view, steps *[]Step) (out evaluation) {
	if steps != nil {
		defer func() {
			name := "condition"
			op := e.op
			if len(e.nodes) == 0 {
				name = fields[e.field]
			}
			if name == "parameter" {
				op += " (percent decoded once)"
				if out.value == unknown {
					if v.row.QueryUnknown {
						op += " · query unavailable"
					} else if v.invalid {
						op += " · malformed or oversized query"
					} else if v.params[e.name].ambiguous {
						op += " · repeated key or missing value delimiter"
					}
				}
			}
			*steps = append(*steps, Step{Field: name, Test: op, Result: out.value.String(), Description: e.description(op)})
		}()
	}
	switch e.op {
	case "not":
		out = e.nodes[0].eval(v, steps)
		out.outside = false
		if out.value != unknown {
			out.value = 1 - out.value
			// Keep only the fields that actually decided the negated condition.
		}
	case "all", "any":
		base, decisive := match, miss
		if e.op == "any" {
			base, decisive = miss, match
		}
		out.value = base
		var supporting, deciding mask
		out.outside = e.op == "any"
		for _, child := range e.nodes {
			c := child.eval(v, steps)
			if e.op == "all" {
				out.outside = out.outside || c.outside
			} else {
				out.outside = out.outside && c.outside
			}
			if c.value == decisive {
				out.value = decisive
			}
			if c.value == unknown && out.value == base {
				out.value = unknown
			}
			out.missing |= c.missing
			if c.value == base {
				supporting |= c.proof
			}
			if c.value == decisive && deciding == 0 {
				deciding = c.proof
			}
			if steps == nil && (out.outside && e.op == "all" || out.value == match && e.op == "any") {
				break
			}
		}
		if out.value == base {
			out.proof = supporting
		} else if out.value == decisive {
			out.proof = deciding
		}
		if out.value != unknown {
			out.missing = 0
		}
	default:
		out.value = e.compare(v)
		switch out.value {
		case match:
			out.proof = bit(e.field)
		case unknown:
			out.missing = bit(e.field)
			if e.field == parameter && v.row.QueryUnknown {
				out.missing = bit(query)
			}
		case miss:
			out.proof = bit(e.field)
			out.outside = e.field <= path
		}
	}
	return out
}

type view struct {
	row                                                  *logs.Request
	target                                               string
	edgeCode, edgeSize, originCode, originSize, upstream int64
	edgeAction                                           string
	catchKnown, conflict, limited                        bool
	params                                               map[string]param
	invalid                                              bool
}

func number(n *int) int64 {
	if n == nil {
		return -1
	}
	return int64(*n)
}
func size(n *int64) int64 {
	if n == nil {
		return -1
	}
	return *n
}

func newView(r *logs.Request) view {
	v := view{row: r, edgeCode: -1, edgeSize: -1, originCode: -1, originSize: -1, upstream: -1, catchKnown: true}
	if r.AtOrigin() {
		v.originCode, v.originSize = int64(r.Status), r.Size
	} else {
		// A proxy can log a control decision or an upstream result without
		// establishing which layer supplied its own status and byte count.
		v.edgeAction, v.upstream = r.EdgeAction, int64(r.OriginStatus)
		if r.AtEdge() {
			v.edgeCode, v.edgeSize = int64(r.Status), r.Size
		}
	}
	if e := r.Edge; e != nil {
		v.edgeCode, v.edgeSize, v.edgeAction = number(e.Status), size(e.Size), e.Action
		v.upstream = int64(e.OriginStatus)
	}
	if o := r.LinkedOrigin; o != nil {
		v.originCode, v.originSize = number(o.Status), size(o.Size)
	}
	v.catchKnown = !r.CatchUnknown && (r.CatchAll || r.Status >= 200 && (r.Size >= 0 || r.Status >= 300 || r.Status == 204 || r.Status == 205 || r.Method == "HEAD"))
	if v.originCode < 200 {
		v.originCode = -1
	}
	if v.upstream < 200 {
		v.upstream = -1
	}
	v.conflict = v.edgeAction == "block" && (v.originCode >= 200 || v.upstream >= 200) || v.originCode >= 200 && v.upstream >= 200 && v.originCode != v.upstream
	return v
}

type param struct {
	value     string
	ambiguous bool
}

func (v *view) parseQuery() {
	v.params = make(map[string]param)
	for q := v.row.Query; q != ""; {
		var pair string
		pair, q, _ = strings.Cut(q, "&")
		if pair == "" {
			continue
		}
		k, s, eq := strings.Cut(pair, "=")
		k, err := url.PathUnescape(k)
		if err != nil || !utf8.ValidString(k) {
			v.invalid = true
			return
		}
		_, duplicate := v.params[k]
		if !duplicate && len(v.params) >= 4096 {
			v.invalid = true
			v.limited = true
			return
		}
		s, err = url.PathUnescape(s)
		if err != nil || !utf8.ValidString(s) {
			v.invalid = true
			return
		}
		v.params[k] = param{s, !eq || duplicate}
	}
}

func result(b bool) verdict {
	if b {
		return match
	}
	return miss
}

func (e *expr) compare(v *view) verdict {
	r := v.row
	if v.conflict && (e.field == originStatus || e.field == upstreamStatus) {
		return unknown
	}
	var text string
	n := int64(-1)
	switch e.field {
	case method:
		text = r.Method
	case host:
		if r.HostInferred {
			return unknown
		}
		text = r.Host
	case path:
		text = r.Path
	case query:
		if r.QueryUnknown {
			return unknown
		}
		text = r.Query
	case target:
		if r.QueryUnknown || r.TargetUnknown || r.Path == "" {
			return unknown
		}
		if v.target == "" {
			v.target = r.URI()
			if r.Query == "" && r.TrailingQuestion {
				v.target += "?"
			}
		}
		text = v.target
	case agent:
		text = r.Agent
	case referer:
		text = r.Referer
	case point:
		text = r.Point
	case action:
		text = v.edgeAction
	case parameter:
		if r.QueryUnknown {
			return unknown
		}
		if v.params == nil {
			v.parseQuery()
		}
		p, ok := v.params[e.name]
		if v.invalid || p.ambiguous {
			return unknown
		}
		return result(ok && p.value == e.text)
	case status:
		n = int64(r.Status)
	case bodySize:
		n = r.Size
	case edgeStatus:
		n = v.edgeCode
	case edgeBytes:
		n = v.edgeSize
	case originStatus:
		n = v.originCode
	case originBytes:
		n = v.originSize
	case upstreamStatus:
		n = v.upstream
	case catchAll:
		if !v.catchKnown {
			return unknown
		}
		return result(r.CatchAll == (e.min == 1))
	}
	if e.field >= status {
		if n < 0 {
			return unknown
		}
		return result(n >= e.min && n <= e.max)
	}
	if e.field != query && (text == "" || text == "-") {
		return unknown
	}
	switch e.op {
	case "contains":
		return result(strings.Contains(text, e.text))
	case "startswith":
		return result(strings.HasPrefix(text, e.text))
	case "endswith":
		return result(strings.HasSuffix(text, e.text))
	default:
		return result(text == e.text)
	}
}
