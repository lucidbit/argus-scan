// Package hunt evaluates declarative web rules outside native visit scoring.
package hunt

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lucidbit/argus-scan/internal/logs"
	"github.com/lucidbit/argus-scan/internal/safe"
)

const Schema = "argus.rule/1"

type Metadata struct {
	ID       string `json:"id"`
	Revision int    `json:"revision"`
	Title    string `json:"title"`
	Author   string `json:"author"`
	Source   string `json:"source"`
	Expected string `json:"expected_use"`
	Limit    string `json:"limit"`
	Next     string `json:"next"`
}

type Spec struct {
	Schema string `json:"schema"`
	Metadata
	When     json.RawMessage `json:"when"`
	Examples []Example       `json:"examples"`
}

type Example struct {
	Expect  string `json:"expect"`
	Request Sample `json:"request"`
}

type Response struct {
	Status *int   `json:"status,omitempty"`
	Bytes  *int64 `json:"bytes,omitempty"`
	Action string `json:"action,omitempty"`
}

// Pointers distinguish a missing field from an explicit empty query or zero.
type Sample struct {
	Host     string    `json:"host,omitempty"`
	Method   string    `json:"method,omitempty"`
	Path     string    `json:"path,omitempty"`
	Query    *string   `json:"query,omitempty"`
	Agent    string    `json:"agent,omitempty"`
	Referer  string    `json:"referer,omitempty"`
	Point    string    `json:"point,omitempty"`
	Status   *int      `json:"status,omitempty"`
	Bytes    *int64    `json:"bytes,omitempty"`
	Edge     *Response `json:"edge,omitempty"`
	Origin   *Response `json:"origin,omitempty"`
	Upstream *Response `json:"upstream,omitempty"`
	CatchAll *bool     `json:"catch_all,omitempty"`
}

func (s Sample) view() (view, error) {
	r := &logs.Request{Host: strings.ToLower(s.Host), Method: strings.ToUpper(s.Method), Path: s.Path, Agent: s.Agent, Referer: s.Referer, Point: s.Point, Status: -1, Size: -1, QueryUnknown: s.Query == nil}
	if s.Query != nil {
		r.Query = *s.Query
	}
	if s.Status != nil {
		r.Status = *s.Status
	}
	if s.Bytes != nil {
		r.Size = *s.Bytes
	}
	if s.CatchAll != nil {
		r.CatchAll = *s.CatchAll
	}
	if s.Method != "" && !logs.ValidMethod(s.Method) {
		return view{}, errors.New("invalid HTTP method in example")
	}
	if s.Path == "" || !strings.HasPrefix(s.Path, "/") && s.Path != "*" {
		return view{}, errors.New("example needs a request path")
	}
	for _, p := range []*Response{s.Edge, s.Origin, s.Upstream, {Status: s.Status, Bytes: s.Bytes}} {
		if p == nil {
			continue
		}
		if p.Status != nil && (*p.Status < 100 || *p.Status > 599) || p.Bytes != nil && *p.Bytes < 0 {
			return view{}, errors.New("invalid example response")
		}
		if p.Action != "" && (p != s.Edge || !validAction(p.Action)) {
			return view{}, errors.New("invalid example edge action")
		}
	}
	if s.Upstream != nil {
		if s.Upstream.Status == nil || s.Upstream.Bytes != nil {
			return view{}, errors.New("upstream accepts a status only")
		}
		r.OriginStatus = *s.Upstream.Status
	}
	if s.Edge != nil {
		if r.AtEdge() {
			return view{}, errors.New("specify edge response only once")
		}
		r.Edge = &logs.EdgeObservation{Status: s.Edge.Status, Action: s.Edge.Action, OriginStatus: r.OriginStatus}
		r.Edge.Size = s.Edge.Bytes
	}
	if s.Origin != nil {
		if r.AtOrigin() {
			return view{}, errors.New("specify origin response only once")
		}
		r.LinkedOrigin = &logs.OriginObservation{Status: s.Origin.Status}
		r.LinkedOrigin.Size = s.Origin.Bytes
	}
	v := newView(r)
	v.catchKnown = s.CatchAll != nil
	return v, nil
}

type Rule struct {
	Spec
	root     *expr
	required mask
	Digest   string
	Content  string
}

func (r *Rule) Fields() []string { return r.required.names() }

var (
	idPattern  = regexp.MustCompile("^[a-z][a-z0-9-]{0,47}/[a-z][a-z0-9-]{0,79}$")
	keyPattern = regexp.MustCompile("^[a-z][a-z0-9_.]*$")
)

// In addition to DisallowUnknownFields, reject duplicate and case-aliased
// keys. A signature authenticates bytes, including any ambiguous syntax.
func strict(data []byte, dst any) error {
	if !utf8.Valid(data) {
		return errors.New("expected UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var read func(int) error
	read = func(depth int) error {
		if depth > 48 {
			return errors.New("excessive JSON depth")
		}
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if tok == nil {
			return errors.New("null is not a field value. Omit absent fields")
		}
		if tok != json.Delim('{') && tok != json.Delim('[') {
			return nil
		}
		var keys map[string]bool
		if tok == json.Delim('{') {
			keys = map[string]bool{}
		}
		for count := 0; dec.More(); count++ {
			if count >= MaxFiles {
				return errors.New("more than 500 entries in a JSON object or array")
			}
			if keys != nil {
				k, err := dec.Token()
				if err != nil {
					return err
				}
				key, ok := k.(string)
				if !ok || len(key) > 96 || !keyPattern.MatchString(key) {
					return errors.New("use lowercase field names")
				}
				if keys[key] {
					return fmt.Errorf("duplicate field %q", key)
				}
				keys[key] = true
				if key == "manifest" || key == "signature" || key == "data" {
					v, err := dec.Token()
					if err != nil {
						return err
					}
					if _, ok := v.(string); !ok {
						return errors.New("use base64 strings for packed bytes")
					}
					continue
				}
			}
			if err := read(depth + 1); err != nil {
				return err
			}
		}
		_, err = dec.Token()
		return err
	}
	if err := read(0); err != nil {
		return located(data, dec.InputOffset(), err)
	}
	end := dec.InputOffset()
	if _, err := dec.Token(); err != io.EOF {
		return located(data, end, errors.New("expected a single JSON document"))
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return located(data, dec.InputOffset(), err)
	}
	return nil
}

// Diagnostics contain field names and verdicts. Never include an example's
// actual parameter values or headers, even when its assertion fails.
type Diagnostic struct {
	File    string `json:"file,omitempty"`
	Code    string `json:"code"`
	Line    int    `json:"line"`
	Column  int    `json:"column"`
	Message string `json:"message"`
	Example int    `json:"example,omitempty"`
	Steps   []Step `json:"steps,omitempty"`
}

func (d *Diagnostic) Error() string {
	at := fmt.Sprintf("line %d column %d", d.Line, d.Column)
	if d.File != "" {
		at = d.File + " " + at
	}
	return at + ": " + d.Message
}

func (d *Diagnostic) position(data []byte, pos int) {
	prefix := data[:max(0, min(len(data), pos))]
	d.Line = bytes.Count(prefix, []byte{'\n'}) + 1
	d.Column = utf8.RuneCount(prefix[bytes.LastIndexByte(prefix, '\n')+1:]) + 1
}

// A decoder reports an unknown property after consuming its entire object.
// Find the named key, skipping quoted values and respecting escaped keys.
func keyOffset(data []byte, name string, nth int) int {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	for {
		start := int(dec.InputOffset())
		tok, err := dec.Token()
		if err != nil {
			return 0
		}
		end := int(dec.InputOffset())
		if tok != name || !bytes.HasPrefix(bytes.TrimSpace(data[end:]), []byte(":")) {
			continue
		}
		nth--
		if nth == 0 {
			return start + bytes.IndexByte(data[start:end], '"')
		}
	}
}

func located(data []byte, pos int64, err error) error {
	switch e := err.(type) {
	case *json.SyntaxError:
		// Token errors can have offsets relative to the current token.
		if cause, ok := json.Unmarshal(data, &json.RawMessage{}).(*json.SyntaxError); ok {
			pos = cause.Offset - 1
		}
	case *json.UnmarshalTypeError:
		pos = e.Offset - 1
	}
	d := &Diagnostic{Code: "invalid_json", Message: safe.Text(err.Error())}
	d.position(data, int(pos))
	return d
}

var badField = regexp.MustCompile(`unknown field "([a-z][a-z0-9_.]*)"`)

func draftError(name string, data []byte, err error) error {
	d, ok := err.(*Diagnostic)
	if !ok {
		d = &Diagnostic{Code: "invalid_rule", Message: safe.Text(err.Error())}
	}
	d.File = name
	switch {
	case badField.MatchString(d.Message):
		field := badField.FindStringSubmatch(d.Message)[1]
		d.Code = "unknown_field"
		d.position(data, keyOffset(data, field, 1))
		if field == "origin.size" {
			d.Message += ". Use origin.bytes"
		}
	case d.Example > 0:
		d.position(data, keyOffset(data, "expect", d.Example))
	case strings.HasPrefix(d.Message, "when:"):
		d.position(data, keyOffset(data, "when", 1))
	case d.Line == 0:
		d.position(data, 0)
	}
	return d
}

func (r *Rule) check() error {
	if r.Schema != Schema {
		return errors.New("set schema to " + Schema)
	}
	if !idPattern.MatchString(r.ID) {
		return errors.New("use a lowercase ID such as team/export-all")
	}
	if r.Revision < 1 {
		return errors.New("set revision to a positive integer")
	}
	for _, m := range []struct{ key, value string }{{"title", r.Title}, {"author", r.Author}, {"source", r.Source}, {"expected_use", r.Expected}, {"limit", r.Limit}, {"next", r.Next}} {
		if strings.TrimSpace(m.value) == "" {
			return fmt.Errorf("supply a nonempty %s", m.key)
		}
		if len(m.value) > 512 || strings.IndexFunc(m.value, unicode.IsControl) >= 0 || safe.Text(m.value) != m.value {
			return fmt.Errorf("use plain text up to 512 bytes without secrets for %s", m.key)
		}
	}
	if len(r.When) == 0 {
		return errors.New("supply a condition in when")
	}
	var raw any
	dec := json.NewDecoder(bytes.NewReader(r.When))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil {
		return fmt.Errorf("when: %w", err)
	}
	budget := 256
	root, err := compile(raw, 1, &budget)
	if err != nil {
		return fmt.Errorf("when: %w", err)
	}
	if !root.constrained() {
		return errors.New("each alternative must include a positive request condition")
	}
	r.root = root
	r.required = root.fields()
	if len(r.Examples) < 2 || len(r.Examples) > 64 {
		return errors.New("provide 2 to 64 examples including a match and a realistic miss")
	}
	var seen [3]bool
	branches := map[*expr]bool{}
	for i, ex := range r.Examples {
		failure := func(message string) *Diagnostic {
			return &Diagnostic{Code: "example_failed", Example: i + 1, Message: fmt.Sprintf("example %d: %s", i+1, message)}
		}
		if ex.Expect != "match" && ex.Expect != "miss" && ex.Expect != "unknown" {
			return failure("set expect to match, miss or unknown")
		}
		v, err := ex.Request.view()
		if err != nil {
			return failure(err.Error())
		}
		got := root.eval(&v, nil)
		if got.value.String() != ex.Expect {
			d := failure(fmt.Sprintf("expected %s, got %s", ex.Expect, got.value))
			root.eval(&v, &d.Steps)
			return d
		}
		seen[got.value] = true
		if got.value == match {
			root.cover(&v, branches)
		}
	}
	if !seen[match] || !seen[miss] {
		return errors.New("examples must demonstrate a match and a miss")
	}
	if r.required & ^(bit(method)|bit(path)) != 0 && !seen[unknown] {
		return errors.New("include an unknown example with a missing field")
	}
	return root.uncovered(branches)
}

// Positive examples must exercise every alternative that could produce a
// lead. Stop at exclusions and do not count branches in a failing parent.
func (e *expr) cover(v *view, seen map[*expr]bool) {
	if e.op == "not" {
		return
	}
	for _, child := range e.nodes {
		if e.op == "any" && child.eval(v, nil).value != match {
			continue
		}
		seen[child] = true
		child.cover(v, seen)
	}
}
func (e *expr) uncovered(seen map[*expr]bool) error {
	if e.op == "not" {
		return nil
	}
	for i, child := range e.nodes {
		if e.op == "any" && !seen[child] {
			return fmt.Errorf("include a matching example for any[%d] (%s)", i, strings.Join(child.fields().names(), ", "))
		}
		if err := child.uncovered(seen); err != nil {
			return err
		}
	}
	return nil
}

// Explain uses the same evaluator as the scan, without disclosing values.
func (r *Rule) Explain(index int) (string, []Step, error) {
	if index < 1 || index > len(r.Examples) {
		return "", nil, errors.New("example number out of range")
	}
	v, err := r.Examples[index-1].Request.view()
	if err != nil {
		return "", nil, err
	}
	var steps []Step
	result := r.root.eval(&v, &steps)
	return result.value.String(), steps, nil
}
