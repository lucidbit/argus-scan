package hunt

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lucidbit/argus-scan/internal/logs"
	"github.com/lucidbit/argus-scan/internal/safe"
	"github.com/lucidbit/argus-scan/internal/triage"
)

const MatchSchema = "argus.matches/1"

type Counts struct {
	Selected     int `json:"selected_physical"`
	Joined       int `json:"joined_pairs"`
	Requests     int `json:"requests"`
	Matching     int `json:"matching_requests"`
	Hits         int `json:"hits"`
	Leads        int `json:"lead_requests"`
	LeadHits     int `json:"lead_hits"`
	NativeOnly   int `json:"native_only"`
	OptionalOnly int `json:"optional_only"`
	Overlap      int `json:"overlap"`
	Visits       int `json:"visits_flagged"`
	Groups       int `json:"rotation_groups"`
	Skipped      int `json:"skipped"`
	Excluded     int `json:"excluded"`
	Allowed      int `json:"allowed"`
}

type Coverage struct {
	ID       string         `json:"id"`
	Matches  int            `json:"match"`
	Miss     int            `json:"miss"`
	Unknown  int            `json:"unknown"`
	Limited  int            `json:"limited,omitempty"`
	Relevant int            `json:"in_scope"`
	Missing  map[string]int `json:"missing,omitempty"`
}

func (c *Coverage) Unavailable() bool { return c.Unknown > 0 && c.Unknown == c.Relevant }

func (c *Coverage) add(e evaluation) {
	if !e.outside {
		c.Relevant++
	}
	switch e.value {
	case match:
		c.Matches++
	case miss:
		c.Miss++
	case unknown:
		c.Unknown++
		if c.Missing == nil {
			c.Missing = map[string]int{}
		}
		for i, name := range fields {
			if e.missing&bit(field(i)) != 0 {
				c.Missing[name]++
			}
		}
	}
}

type Hit struct {
	ID       string   `json:"id"`
	Revision int      `json:"revision,omitempty"`
	Author   string   `json:"author"`
	Source   string   `json:"source"`
	Content  string   `json:"content"`
	Baseline bool     `json:"baseline_dependent,omitempty"`
	Level    string   `json:"level,omitempty"`
	Fields   []string `json:"fields,omitempty"`
}

type Observation struct {
	Source          int       `json:"source"`
	Line            int       `json:"line"`
	Point           string    `json:"point"`
	At              time.Time `json:"at"`
	Status          *int      `json:"status"`
	Bytes           *int64    `json:"bytes"`
	Action          string    `json:"action,omitempty"`
	Upstream        int       `json:"upstream_status,omitempty"`
	AgentFromHere   bool      `json:"supplied_user_agent,omitempty"`
	RefererFromHere bool      `json:"supplied_referer,omitempty"`
}

type Record struct {
	Schema       string        `json:"schema,omitempty"`
	RunID        string        `json:"run_id,omitempty"`
	Type         string        `json:"type,omitempty"`
	ID           string        `json:"id"`
	Timestamp    time.Time     `json:"@timestamp"`
	Client       string        `json:"client"`
	Host         string        `json:"host"`
	Method       string        `json:"method"`
	Path         string        `json:"path"`
	Truncated    bool          `json:"path_truncated,omitempty"`
	Observations []Observation `json:"observations"`
	Hits         []Hit         `json:"hits"`
	Review       string        `json:"review,omitempty"`
	CatchAll     bool          `json:"catch_all,omitempty"`
}

type Result struct {
	ReadPartial   bool           `json:"read_partial"`
	MissingAgent  int            `json:"missing_user_agent"`
	Selection     logs.Selection `json:"selection"`
	Separate      bool           `json:"separate_files"`
	Demo          bool           `json:"synthetic,omitempty"`
	Profile       string         `json:"profile"`
	Content       []Source       `json:"content"`
	Counts        Counts         `json:"counts"`
	Coverage      []Coverage     `json:"rule_coverage"`
	RulesPartial  bool           `json:"rules_partial"`
	Partial       bool           `json:"partial"`
	EndpointCount int            `json:"endpoint_count"`
	Endpoints     []*Endpoint    `json:"endpoints,omitempty"`
	Stream        bool           `json:"matches_exported"`
}

type Review struct {
	Result
	// CountsOnly skips all request evidence, including temporary endpoint files, for --share.
	CountsOnly  bool        `json:"-"`
	Active      *Catalog    `json:"-"`
	Diff        *Comparison `json:"-"`
	id, version string
	groups      groups
	enc         *json.Encoder
	byID        map[string]*Rule
}

func New(ctx context.Context, c *Catalog, version string, w io.Writer, separate bool) (*Review, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	r := &Review{Active: c, id: hex.EncodeToString(id[:]), version: version, byID: map[string]*Rule{}}
	r.Profile = c.Profile
	if r.Profile == "" {
		r.Profile = "core"
	}
	r.Content = slices.Clone(c.Content)
	if r.Content == nil {
		r.Content = []Source{}
	}
	r.Coverage = make([]Coverage, 0, len(c.Rules))
	r.Separate = separate
	r.groups.separate = separate
	r.groups.ctx = ctx
	for _, rule := range c.Rules {
		r.byID[rule.ID] = rule
		r.Coverage = append(r.Coverage, Coverage{ID: rule.ID})
	}
	if w != nil {
		r.enc = json.NewEncoder(w)
		r.Stream = true
	}
	return r, nil
}

func (r *Review) Lookup(id string) *Rule { return r.byID[id] }

func (r *Review) Close() error { return r.groups.close() }

func (ev evaluation) limited(v *view) bool {
	return ev.value == unknown && (v.limited && ev.missing&bit(parameter) != 0 || v.row.CatchUnknown && ev.missing&bit(catchAll) != 0)
}

func (r *Review) Observe(row *logs.Request, native []triage.RequestHit) error {
	if err := r.groups.ctx.Err(); err != nil {
		return err
	}
	v := newView(row)
	r.Counts.Requests++
	var after []evaluation
	if r.Diff != nil {
		after = make([]evaluation, len(r.Coverage))
	}
	var hits []Hit
	optional := 0
	for i, rule := range r.Active.Rules {
		ev := rule.root.eval(&v, nil)
		r.Coverage[i].add(ev)
		if ev.limited(&v) {
			r.Coverage[i].Limited++
		}
		if r.Diff != nil {
			after[i] = ev
		}
		if ev.value == match {
			optional++
			if r.CountsOnly {
				continue
			}
			hits = append(hits, Hit{ID: rule.ID, Revision: rule.Revision, Content: rule.Content, Author: rule.Author, Source: rule.Source, Fields: ev.proof.names()})
		}
	}
	if r.Diff != nil {
		r.Diff.compare(&v, after, hits, len(native) > 0)
	}
	if optional == 0 && len(native) == 0 {
		return nil
	}
	r.Counts.Matching++
	lead := optional > 0
	if lead {
		r.Counts.Leads++
		r.Counts.LeadHits += optional
		if len(native) > 0 {
			r.Counts.Overlap++
		} else {
			r.Counts.OptionalOnly++
		}
	} else {
		r.Counts.NativeOnly++
	}
	r.Counts.Hits += optional
	keep := !r.CountsOnly && (lead || r.enc != nil)
	for i, h := range native {
		if slices.ContainsFunc(native[:i], func(prev triage.RequestHit) bool { return h.ID == prev.ID }) {
			continue
		}
		r.Counts.Hits++
		if !keep {
			continue
		}
		hits = append(hits, Hit{ID: h.ID, Content: "argus", Author: "Argus", Source: "embedded-" + r.version, Level: h.Level, Baseline: h.ID == "LARGE-ANSWER"})
	}
	if !keep {
		return nil
	}
	slices.SortFunc(hits, func(a, b Hit) int { return strings.Compare(a.ID, b.ID) })
	rec := record(row)
	rec.Schema, rec.Type, rec.RunID, rec.Hits = MatchSchema, "match", r.id, hits
	if lead {
		rec.Review = v.outcome()
	}
	if r.enc != nil {
		if err := r.enc.Encode(rec); err != nil {
			return err
		}
	}
	if lead {
		return r.groups.add(row, rec)
	}
	return nil
}

func (v *view) outcome() string {
	switch {
	case v.conflict:
		return "conflict"
	case v.edgeAction == "block":
		return "blocked"
	case v.row.CatchAll:
		return "catch_all"
	case v.originCode >= 200:
		return "origin_recorded"
	case v.upstream >= 200:
		return "upstream_reported"
	case v.row.AtEdge() || v.row.Edge != nil:
		return "edge_only"
	default:
		return "unresolved"
	}
}

func clean(s string, limit int) string {
	s = safe.Text(s)
	if len(s) > limit {
		return strings.ToValidUTF8(s[:limit], "") + "…"
	}
	return strings.Clone(s)
}

func sourceID(row *logs.Request) string {
	return strconv.Itoa(row.FileNumber) + ":" + strconv.Itoa(row.Line)
}

func record(r *logs.Request) Record {
	// Never materialize r.URI(), the query, raw header or request ID in this stream.
	p, _, _ := strings.Cut(r.Path, "?")
	path := clean(p, 256)
	e := Record{ID: sourceID(r), Timestamp: r.Time, Client: clean(r.IP, 100), Method: clean(r.Method, 20), Path: path, Truncated: path != r.Path, CatchAll: r.CatchAll}
	if !r.HostInferred {
		e.Host = clean(r.Host, 255)
	}
	o := Observation{Source: r.FileNumber, Line: r.Line, Point: clean(r.Point, 40), At: r.Time, Action: r.EdgeAction}
	if !r.AtOrigin() {
		o.Upstream = r.OriginStatus
	}
	if r.Status >= 0 {
		code := r.Status
		o.Status = &code
	}
	if r.Size >= 0 {
		n := r.Size
		o.Bytes = &n
	}
	e.Observations = append(e.Observations, o)
	linked := func(j logs.JoinedSource, code *int, action string, upstream int) {
		e.Observations = append(e.Observations, Observation{Source: j.FileNumber, Line: j.Line, Point: clean(j.Point, 40), At: j.Time, Status: code, Bytes: j.Size, Action: action, Upstream: upstream, AgentFromHere: j.SuppliedAgent, RefererFromHere: j.SuppliedReferer})
	}
	if ed := r.Edge; ed != nil {
		linked(ed.JoinedSource, ed.Status, ed.Action, ed.OriginStatus)
	}
	if or := r.LinkedOrigin; or != nil {
		linked(or.JoinedSource, or.Status, "", 0)
	}
	return e
}

// ReadSummary preserves the reason a private scan is incomplete. A reader
// can recover records before a late file error, even with no skipped lines.
func (r *Review) ReadSummary(s *logs.Stats) map[string]any {
	read := map[string]any{"partial": r.ReadPartial, "observations": s.Observations, "missing_user_agent": s.MissingAgent}
	if len(s.Errors) > 0 {
		read["errors"] = s.Errors
	}
	if len(s.Unread) > 0 {
		read["unread"] = s.Unread
	}
	return read
}

// Finish runs only after the entire selected input has been processed.
func (r *Review) Finish(ctx context.Context, s logs.Stats, joined, visits, rotations int, partial bool, limits []string) error {
	c := &r.Counts
	c.Selected, c.Joined, c.Allowed, c.Excluded, c.Skipped = s.Observations, joined, s.Allowed, s.Excluded, s.Skipped
	c.Visits, c.Groups = visits, rotations
	if c.Requests != s.Requests || c.Selected-c.Allowed-c.Joined != c.Requests || c.Matching != c.OptionalOnly+c.NativeOnly+c.Overlap || c.Leads != c.Overlap+c.OptionalOnly {
		return errors.New("request counts did not reconcile")
	}
	for _, cov := range r.Coverage {
		if cov.Matches+cov.Miss+cov.Unknown != c.Requests {
			return errors.New("incomplete rule evaluation")
		}
		if cov.Unavailable() || cov.Limited > 0 {
			r.RulesPartial = true
		}
	}
	if r.Diff != nil && r.Diff.partial() {
		r.RulesPartial = true
	}
	r.ReadPartial = partial
	r.MissingAgent = s.MissingAgent
	r.Partial = partial || r.RulesPartial
	if !r.CountsOnly {
		if err := r.groups.finish(ctx, &r.Result); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if r.enc == nil {
		return nil
	}
	type input struct {
		Source int    `json:"source"`
		Name   string `json:"name"`
		SHA    string `json:"sha256,omitempty"`
	}
	var inputs []input
	for i, f := range s.Files {
		inputs = append(inputs, input{i + 1, f.Path, f.SHA256})
	}
	if limits == nil {
		limits = []string{}
	}
	summary := r.Result
	summary.Endpoints = nil
	return r.enc.Encode(struct {
		Schema string            `json:"schema"`
		RunID  string            `json:"run_id"`
		Type   string            `json:"type"`
		Engine map[string]string `json:"engine"`
		Inputs []input           `json:"inputs"`
		Read   map[string]any    `json:"read"`
		Result
		Limits   []string `json:"limits"`
		Complete bool     `json:"complete"`
	}{MatchSchema, r.id, "summary", map[string]string{"name": "argus", "version": r.version, "native": "embedded-" + r.version}, inputs, r.ReadSummary(&s), summary, limits, true})
}

func (r *Review) EachEndpoint(fn func(*Endpoint) error) error { return r.groups.each(fn) }
