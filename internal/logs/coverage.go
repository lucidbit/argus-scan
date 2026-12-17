package logs

import (
	"strings"
	"time"
)

type Day struct {
	Date           string `json:"date"`
	Grade          string `json:"grade"`
	Observations   int    `json:"observations"`
	MissingAgent   int    `json:"missing_user_agent"`
	MissingOutcome int    `json:"missing_outcome"`
	MissingCore    int    `json:"missing_core"`
	OriginKnown    int    `json:"origin_status_known"`
	Gap            bool   `json:"gap_over_one_hour"`
}

type Coverage struct {
	Days           []Day        `json:"days"`
	ScopeIssues    []ScopeIssue `json:"scope_issues,omitempty"`
	First          *time.Time   `json:"first,omitempty"`
	Last           *time.Time   `json:"last,omitempty"`
	Late           int          `json:"late"`
	Excluded       int          `json:"excluded"`
	Unresolved     int          `json:"unresolved_forwarding"`
	Derived        int          `json:"derived_clients"`
	Limited        bool         `json:"calendar_limited"`
	MissingCore    int          `json:"missing_core"`
	MissingOutcome int          `json:"missing_outcome"`
	OriginKnown    int          `json:"origin_status_known"`
}

// ScopeIssue identifies a non-adequate day in a multi-scope selection.
// Source is populated only when files are independent applications.
type ScopeIssue struct {
	Day
	Host   string `json:"host,omitempty"`
	Point  string `json:"observation_point,omitempty"`
	Source int    `json:"source,omitempty"`
}

// No gap inside a clock hour can exceed one hour. Its first and last
// timestamps suffice even when files arrive in reverse chronological order.
type hour struct{ first, last time.Time }
type daily struct {
	Day
	hours   [24]hour
	missing int
}
type calendar map[time.Time]*daily

const (
	maxDays      = 3660
	maxScopeDays = 16384
)

// Keep the overall observation counts, but grade each application and
// observation point independently. Bound both stored and expanded days
// so a long date range with many sparse hosts cannot multiply the work.
type calendars struct {
	all     calendar
	byScope map[string]*scopeCalendar
	ordered []*scopeCalendar
	stored  int
}

type scopeCalendar struct {
	identity ScopeIssue
	days     calendar
	stats    Stats
}

func (c *calendars) observe(r *Request, s *Stats, separate bool) {
	if c.all == nil {
		c.all = calendar{}
		c.byScope = make(map[string]*scopeCalendar)
	}
	c.all.observe(r, s)
	part := c.byScope[r.Scope]
	if c.stored >= maxScopeDays && (part == nil || part.days[r.Time.Truncate(24*time.Hour)] == nil) {
		s.Limited = true
		return
	}
	if part == nil {
		part = &scopeCalendar{days: calendar{}}
		part.identity.Host = strings.Clone(r.Host)
		part.identity.Point = strings.Clone(r.Point)
		if separate {
			part.identity.Source = r.FileNumber
		}
		c.byScope[r.Scope] = part
		c.ordered = append(c.ordered, part)
	}
	before := len(part.days)
	part.days.observe(r, &part.stats)
	c.stored += len(part.days) - before
}

func (c *calendars) finish(s *Stats, sel Selection) {
	c.all.finish(s, sel, maxDays)
	if len(s.Days) == 0 {
		return
	}
	// A requested host without records cannot borrow another host's data.
	if len(sel.Apps) > 0 {
		seen := make(map[string]bool)
		for _, part := range c.ordered {
			seen[part.identity.Host] = true
		}
		for _, app := range sel.Apps {
			if !seen[app] {
				if len(c.ordered) >= maxScopeDays {
					s.Limited = true
					break
				}
				part := &scopeCalendar{identity: ScopeIssue{Host: app}}
				part.stats.First, part.stats.Last = s.First, s.Last
				c.ordered = append(c.ordered, part)
			}
		}
	}
	if len(c.ordered) <= 1 {
		return
	}
	overall := make(map[string]*Day, len(s.Days))
	for i := range s.Days {
		overall[s.Days[i].Date] = &s.Days[i]
	}
	remaining := maxScopeDays
	for _, part := range c.ordered {
		p := &part.stats
		// Unparseable lines cannot be attributed to an application.
		p.Requests, p.Excluded, p.Skipped, p.Errors = s.Requests, s.Excluded, s.Skipped, s.Errors
		part.days.finish(p, sel, min(remaining, maxDays))
		remaining -= len(p.Days)
		s.Limited = s.Limited || p.Limited
		for _, day := range p.Days {
			if day.Grade == "adequate" {
				continue
			}
			issue := part.identity
			issue.Day = day
			s.ScopeIssues = append(s.ScopeIssues, issue)
			if d := overall[day.Date]; d != nil {
				d.Gap = d.Gap || day.Gap
				if d.Grade == "adequate" || day.Grade == "insufficient" {
					d.Grade = day.Grade
				}
			}
		}
	}
}

func (c calendar) observe(r *Request, s *Stats) {
	t := r.Time
	if s.First == nil {
		first, last := t, t
		s.First, s.Last = &first, &last
	}
	if t.Before(*s.First) {
		*s.First = t
	}
	if t.After(*s.Last) {
		*s.Last = t
	}
	date := t.Truncate(24 * time.Hour)
	d := c[date]
	if d == nil {
		if len(c) >= maxDays {
			s.Limited = true
			return
		}
		d = &daily{}
		c[date] = d
	}
	d.Observations++
	if r.Client() == "-" {
		d.MissingAgent++
	}
	if r.Method == "" || r.Path == "" || r.IP == "-" {
		d.MissingCore++
		s.MissingCore++
	}
	missing := r.Status < 200 && r.EdgeAction == "" && r.Origin() == 0
	if missing {
		d.MissingOutcome++
		s.MissingOutcome++
	}
	if missing || r.Client() == "-" {
		d.missing++
	}
	if r.Origin() > 0 {
		d.OriginKnown++
		s.OriginKnown++
	}
	h := &d.hours[t.Hour()]
	if h.first.IsZero() || t.Before(h.first) {
		h.first = t
	}
	if t.After(h.last) {
		h.last = t
	}
}

func (c calendar) finish(s *Stats, sel Selection, limit int) {
	start, end := s.First, s.Last
	if sel.Since != nil {
		start = sel.Since
	}
	if sel.Until != nil {
		t := sel.Until.Add(-time.Nanosecond)
		end = &t
	}
	s.Days = []Day{}
	if start == nil || end == nil {
		return
	}
	previous := *start
	for day := start.Truncate(24 * time.Hour); !day.After(*end); day = day.Add(24 * time.Hour) {
		if len(s.Days) >= limit {
			s.Limited = true
			break
		}
		d := c[day]
		if d == nil {
			d = &daily{}
		}
		d.Date = day.Format(time.DateOnly)
		for _, h := range d.hours {
			if h.first.IsZero() {
				continue
			}
			if h.first.Sub(previous) > time.Hour {
				d.Gap = true
				if i := len(s.Days) - 1; i >= 0 && previous.Before(day) {
					prev := &s.Days[i]
					prev.Gap = true
					if prev.Grade == "adequate" {
						prev.Grade = "partial"
					}
				}
			}
			previous = h.last
		}
		boundary := day.Add(24 * time.Hour)
		if boundary.After(*end) {
			boundary = *end
		}
		if boundary.Sub(previous) > time.Hour {
			d.Gap = true
		}
		// Skipped lines have no reliable date. Report them globally and
		// conservatively qualify the whole calendar if parsing falls short.
		parsed, total := s.Requests+s.Excluded, s.Requests+s.Excluded+s.Skipped
		switch {
		case d.Observations == 0 || d.MissingCore > 0 || 5*parsed < 4*total:
			d.Grade = "insufficient"
		case d.Gap || d.missing*20 > d.Observations || 20*parsed < 19*total || len(s.Errors) > 0:
			d.Grade = "partial"
		default:
			d.Grade = "adequate"
		}
		s.Days = append(s.Days, d.Day)
	}
}

func (s *Stats) Incomplete() bool {
	if s.Requests == 0 || s.Skipped > 0 || len(s.Errors) > 0 || s.Limited || s.Unresolved > 0 {
		return true
	}
	for _, d := range s.Days {
		if d.Grade != "adequate" {
			return true
		}
	}
	return false
}
