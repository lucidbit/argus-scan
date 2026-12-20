package scan

import (
	"bufio"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lucidbit/argus-scan/internal/logs"
	"github.com/lucidbit/argus-scan/internal/safe"
	"github.com/lucidbit/argus-scan/internal/triage"
)

// Watch is an investigator's list of addresses and networks to follow,
// whether or not they produce findings. The report says which never appeared.
type Watch struct {
	entries []netip.Prefix
	labels  []string
	// single maps a one-address entry to its index, and networks lists the
	// others, so a long list of addresses costs one lookup per address.
	single   map[netip.Addr]int
	networks []int
}

func (w *Watch) add(p netip.Prefix, label string) {
	if w.single == nil {
		w.single = map[netip.Addr]int{}
	}
	if p.IsSingleIP() {
		if _, dup := w.single[p.Addr()]; dup {
			return
		}
		w.single[p.Addr()] = len(w.entries)
	} else {
		if slices.ContainsFunc(w.networks, func(i int) bool { return w.entries[i] == p }) {
			return
		}
		w.networks = append(w.networks, len(w.entries))
	}
	w.entries = append(w.entries, p)
	w.labels = append(w.labels, label)
}

// WatchStat is what the logs showed of one watched entry.
type WatchStat struct {
	Indicator string `json:"indicator"`
	Seen      bool   `json:"seen"`
	Addresses int    `json:"addresses"`
	Requests  int    `json:"requests"`
	Visits    int    `json:"visits"`
	Flagged   int    `json:"flagged_visits"`
	// Allowlisted counts the requests, among Requests, that the allowlist
	// kept out of analysis. They make no visits.
	Allowlisted int        `json:"allowlisted_requests,omitempty"`
	First       *time.Time `json:"first,omitempty"`
	Last        *time.Time `json:"last,omitempty"`
}

const maxWatched = 10000

// ParseWatch reads addresses and canonical networks separated by commas,
// spaces or new lines. A # starts a comment.
func ParseWatch(text string) (*Watch, error) {
	w := &Watch{}
	for _, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		for _, item := range strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\r' }) {
			p, err := netip.ParsePrefix(item)
			if err != nil {
				a, e := netip.ParseAddr(item)
				if e != nil || a.Zone() != "" {
					return nil, fmt.Errorf("invalid watched address %q", safe.Text(item))
				}
				a = a.Unmap()
				p = netip.PrefixFrom(a, a.BitLen())
			} else if p != p.Masked() {
				return nil, fmt.Errorf("watched network %q is not canonical", safe.Text(item))
			}
			if w.add(p, item); len(w.entries) > maxWatched {
				return nil, fmt.Errorf("a watch list holds up to %d entries", maxWatched)
			}
		}
	}
	if len(w.entries) == 0 {
		return nil, errors.New("the watch list is empty")
	}
	return w, nil
}

// ReadWatch reads a watch list file.
func ReadWatch(r io.Reader) (*Watch, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	return ParseWatch(string(b))
}

// Merge adds another list's entries.
func (w *Watch) Merge(other *Watch) *Watch {
	if w == nil {
		return other
	}
	if other == nil {
		return w
	}
	for i, p := range other.entries {
		w.add(p, other.labels[i])
	}
	return w
}

// watchState tallies the watched entries during the sorted pass. Records of
// one address arrive together, so distinct addresses count cheaply. The
// allowlist removes its records while the logs are read, so those are
// tallied then, with their addresses remembered to count each once.
type watchState struct {
	list    *Watch
	stats   []WatchStat
	last    string
	hits    []int
	allowed map[watchedAddress]bool
}

type watchedAddress struct {
	entry int
	addr  netip.Addr
}

func newWatchState(w *Watch) *watchState {
	if w == nil {
		return nil
	}
	s := &watchState{list: w, stats: make([]WatchStat, len(w.entries))}
	for i, label := range w.labels {
		s.stats[i].Indicator = label
	}
	return s
}

// match returns the entries that contain ip, cached for the current address.
func (s *watchState) match(ip string) []int {
	if s == nil {
		return nil
	}
	if ip == s.last {
		return s.hits
	}
	s.last = ip
	a, err := netip.ParseAddr(ip)
	if err != nil {
		s.hits = s.hits[:0]
		return nil
	}
	a = a.Unmap()
	s.hits = s.entries(s.hits[:0], a)
	for _, i := range s.hits {
		if !s.allowed[watchedAddress{i, a}] {
			s.stats[i].Addresses++
		}
	}
	return s.hits
}

// entries appends the entries that contain a.
func (s *watchState) entries(dst []int, a netip.Addr) []int {
	if i, ok := s.list.single[a]; ok {
		dst = append(dst, i)
	}
	for _, i := range s.list.networks {
		if s.list.entries[i].Contains(a) {
			dst = append(dst, i)
		}
	}
	return dst
}

func (s *watchState) observe(r *logs.Request) bool {
	hits := s.match(r.IP)
	for _, i := range hits {
		s.stats[i].add(r.Time)
	}
	return len(hits) > 0
}

// observeAllowed tallies a record that the allowlist keeps out of analysis,
// in input order, and reports whether it is watched.
func (s *watchState) observeAllowed(r *logs.Request) bool {
	if s == nil {
		return false
	}
	a, err := netip.ParseAddr(r.IP)
	if err != nil {
		return false
	}
	a = a.Unmap()
	var buf [4]int
	hits := s.entries(buf[:0], a)
	for _, i := range hits {
		st := &s.stats[i]
		st.add(r.Time)
		st.Allowlisted++
		if key := (watchedAddress{i, a}); !s.allowed[key] {
			if s.allowed == nil {
				s.allowed = map[watchedAddress]bool{}
			}
			s.allowed[key] = true
			st.Addresses++
		}
	}
	return len(hits) > 0
}

func (st *WatchStat) add(t time.Time) {
	st.Seen = true
	st.Requests++
	if st.First == nil || t.Before(*st.First) {
		st.First = &t
	}
	if st.Last == nil || t.After(*st.Last) {
		st.Last = &t
	}
}

func (s *watchState) visit(ip string, flagged bool) {
	for _, i := range s.match(ip) {
		s.stats[i].Visits++
		if flagged {
			s.stats[i].Flagged++
		}
	}
}

// Timeline holds every request of the visits that became findings or came
// from a watched address, spooled to private temporary storage during the
// sorted pass. Close removes it.
type Timeline struct {
	file      *os.File
	out       *bufio.Writer
	csv       *csv.Writer
	rows, max int
	visits    []timelineVisit
	start     int64
	pending   int
	skipped   int
	// Omitted counts requests of kept visits beyond the row limit.
	Omitted int
	// GroupsLeftOut counts rotation groups whose requests a second read
	// could not export, because an input was standard input.
	GroupsLeftOut int
}

type timelineVisit struct {
	ip, application, point string
	first                  time.Time
	watched, allowed       bool
	// group is the 1-based rotation group whose requests the rows are.
	group int
}

// DefaultTimelineRows bounds the spool.
const DefaultTimelineRows = 1_000_000

func newTimeline(max int) (*Timeline, error) {
	f, err := os.CreateTemp("", "argus-timeline-*")
	if err != nil {
		return nil, err
	}
	t := &Timeline{file: f, max: max}
	t.out = bufio.NewWriterSize(f, 64<<10)
	t.csv = csv.NewWriter(t.out)
	return t, nil
}

// Close removes the spool.
func (t *Timeline) Close() error {
	if t == nil || t.file == nil {
		return nil
	}
	name := t.file.Name()
	err := t.file.Close()
	t.file = nil
	return errors.Join(err, os.Remove(name))
}

// Rows is the number of requests in the timeline.
func (t *Timeline) Rows() int {
	if t == nil {
		return 0
	}
	return t.rows
}

func timelineFields(r *logs.Request) []string {
	status, size := "", ""
	if r.Status >= 0 {
		status = strconv.Itoa(r.Status)
	}
	if r.Size >= 0 {
		size = strconv.FormatInt(r.Size, 10)
	}
	limit := func(s string, n int) string {
		s = safe.Text(s)
		if len(s) > n {
			s = strings.ToValidUTF8(s[:n], "") + "…"
		}
		return s
	}
	origin := ""
	if r.OriginStatus > 0 {
		origin = strconv.Itoa(r.OriginStatus)
	}
	return []string{r.Time.Format(time.RFC3339Nano), limit(r.IP, 100), limit(r.ObservedPeer(), 100), limit(r.Method, 20), limit(r.URI(), 2048),
		status, origin, limit(r.EdgeAction, 40), size, limit(r.Referer, 512), limit(r.Agent, 512), limit(r.User, 128), limit(r.Point, 40), limit(r.Host, 255),
		limit(r.RequestID, 256), r.File, strconv.Itoa(r.Line)}
}

// spool writes a segment of the current visit provisionally.
func (t *Timeline) spool(rows []logs.Request) error {
	for i := range rows {
		if t.rows+t.pending >= t.max {
			t.skipped++
			continue
		}
		rec := append([]string{strconv.Itoa(len(t.visits))}, timelineFields(&rows[i])...)
		if err := t.csv.Write(rec); err != nil {
			return err
		}
		t.pending++
	}
	t.csv.Flush()
	return t.csv.Error()
}

// keep commits the spooled rows of the current visit.
func (t *Timeline) keep(v timelineVisit) error {
	t.visits = append(t.visits, v)
	t.rows += t.pending
	t.Omitted += t.skipped
	t.pending, t.skipped = 0, 0
	if err := t.out.Flush(); err != nil {
		return err
	}
	offset, err := t.file.Seek(0, io.SeekCurrent)
	t.start = offset
	return err
}

// drop rewinds the spool to the end of the last kept visit.
func (t *Timeline) drop() error {
	t.skipped = 0
	if t.pending == 0 {
		return nil
	}
	t.pending = 0
	if err := t.out.Flush(); err != nil {
		return err
	}
	if err := t.file.Truncate(t.start); err != nil {
		return err
	}
	_, err := t.file.Seek(t.start, io.SeekStart)
	return err
}

// Header lists the timeline columns after the finding and watch columns.
var TimelineHeader = []string{"finding", "watched", "time", "client", "peer", "method", "target", "status", "origin_status", "edge_action", "size", "referer", "user_agent", "user", "observation_point", "application", "request_id", "source_file", "line"}

// Write passes the timeline to emit by client and time, labeling each
// request with its finding ID. A visit that left the retained findings keeps
// only its watch label, or is skipped.
func (t *Timeline) Write(emit func([]string) error, findings []triage.Incident) error {
	if t == nil {
		return nil
	}
	ids := map[timelineVisit]string{}
	for i, v := range findings {
		ids[timelineVisit{ip: v.IP, application: v.Application, point: v.Point, first: v.First}] = fmt.Sprintf("F-%04d", i+1)
	}
	if err := t.out.Flush(); err != nil {
		return err
	}
	if _, err := t.file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	defer t.file.Seek(0, io.SeekEnd)
	rd := csv.NewReader(bufio.NewReaderSize(io.LimitReader(t.file, t.start), 64<<10))
	rd.FieldsPerRecord = len(TimelineHeader) - 1
	for {
		rec, err := rd.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		n, err := strconv.Atoi(rec[0])
		if err != nil || n < 0 || n >= len(t.visits) {
			return errors.New("damaged timeline spool")
		}
		v := t.visits[n]
		if v.group > 0 {
			if err := emit(append([]string{fmt.Sprintf("R-%04d", v.group), ""}, rec[1:]...)); err != nil {
				return err
			}
			continue
		}
		watched, allowed := v.watched, v.allowed
		v.watched, v.allowed = false, false
		id := ids[v]
		if id == "" && !watched {
			continue
		}
		label := ""
		switch {
		case allowed:
			label = "allowlisted"
		case watched:
			label = "yes"
		}
		if err := emit(append([]string{id, label}, rec[1:]...)); err != nil {
			return err
		}
	}
}

// addGroups exports the requests of each rotation group: every request its
// addresses sent to the group's application, between its first and last
// request. A group is decided only after the sorted pass, so this reads the
// inputs a second time, with the same selection and allowlist. Standard input
// cannot be read again, so its groups are counted as left out.
func (t *Timeline) addGroups(ctx context.Context, files []logs.Input, o Options, groups []triage.Rotation) error {
	if t == nil || len(groups) == 0 {
		return nil
	}
	if slices.ContainsFunc(files, func(f logs.Input) bool { return f.Path == "-" }) {
		t.GroupsLeftOut = len(groups)
		return nil
	}
	type window struct {
		visit              int
		first, last        time.Time
		application, point string
	}
	byIP := map[string][]window{}
	for i, g := range groups {
		visit := len(t.visits)
		t.visits = append(t.visits, timelineVisit{group: i + 1})
		for _, a := range g.Addresses {
			byIP[a] = append(byIP[a], window{visit, g.First, g.Last, g.Application, g.Point})
		}
	}
	_, err := logs.ReadSelected(ctx, files, nil, nil, o.Selection, func(r logs.Request) error {
		windows := byIP[r.IP]
		if len(windows) == 0 || o.Allow.Contains(r.IP, r.Time) {
			return nil
		}
		if o.SeparateFiles && r.Host == "" {
			r.Host = r.File
		}
		application, point := triage.Scope(&r)
		for _, w := range windows {
			if r.Time.Before(w.first) || r.Time.After(w.last) || application != w.application || point != w.point {
				continue
			}
			if t.rows >= t.max {
				t.Omitted++
				continue
			}
			if err := t.csv.Write(append([]string{strconv.Itoa(w.visit)}, timelineFields(&r)...)); err != nil {
				return err
			}
			t.rows++
		}
		return nil
	})
	if err != nil {
		return err
	}
	t.csv.Flush()
	if err := t.csv.Error(); err != nil {
		return err
	}
	if err := t.out.Flush(); err != nil {
		return err
	}
	t.start, err = t.file.Seek(0, io.SeekCurrent)
	return err
}
