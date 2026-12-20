package triage

import (
	"cmp"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lucidbit/argus-scan/internal/logs"
	"github.com/lucidbit/argus-scan/internal/safe"
)

// Rotation is a hypothesis about a shared task. It never moves a response,
// identity, or framework association onto another address.
type Rotation struct {
	Rule            string         `json:"rule"`
	Severity        string         `json:"severity"`
	SeverityReason  string         `json:"severity_reason"`
	Priority        string         `json:"priority"`
	Application     string         `json:"application"`
	Point           string         `json:"observation_point"`
	First           time.Time      `json:"first"`
	Last            time.Time      `json:"last"`
	Addresses       []string       `json:"addresses"`
	Requests        int            `json:"requests"`
	Blocked         int            `json:"edge_blocked"`
	OriginResponses int            `json:"origin_responses"`
	Responses       map[string]int `json:"outcomes"`
	BatchPattern    bool           `json:"batch_pattern,omitempty"`
	Reason          string         `json:"reason"`
	Evidence        []Record       `json:"evidence"`
}

type candidate struct {
	record      Record
	number      uint64
	order       int
	context     bool
	batchClient key
}
type groupKey struct {
	app, value key
	kind       string
}
type group struct {
	host, point string
	peer        string
	base, next  int
	capped      bool
	rows        []candidate
}
type collector struct {
	config               *Config
	byKey                map[groupKey]*group
	count, sequenceCount int
	limited              bool
}

var intent = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(i[0-9]{4,10}|zz[a-z0-9]{4,18})(?:[^a-z0-9]|$)`)
var scriptSeries = regexp.MustCompile(`(?i)^(.*[/_.-][a-z_]{0,32})[0-9]{1,12}(\.(?:php[0-9]?|aspx?|jsp|phtml|ashx|cfm))$`)

func rotationCandidate(r *logs.Request, kind string, num uint64, context bool) candidate {
	row := candidate{record: record(r), number: num, order: r.InputOrder, context: context}
	// A label alone cannot explain a sequence. Only consider ordinary
	// reads on a known application with no contrary request evidence.
	if kind == "DISTRIBUTED-ENUM" && !context && ordinaryRead(r) {
		row.batchClient = id(r.Agent + "\x00" + r.User)
	}
	return row
}

func ordinaryRead(r *logs.Request) bool {
	if r.Host == "" || r.Client() == "-" || r.Precision == "minute" || r.Query != "" ||
		r.Forwarded != "" && r.Peer == "" || r.Status != 200 || r.Origin() != 0 && r.Origin() != 200 {
		return false
	}
	action := r.EdgeAction
	if r.Edge != nil {
		action = r.Edge.Action
		if r.Edge.Status != nil && *r.Edge.Status != 200 {
			return false
		}
	}
	return action == "" || action == "allow"
}

// addOnce keeps one observation per address and value, sparing the shared
// candidate budget for rules that only need to know an address took part.
// The sorter feeds one client at a time. A later observation with context
// replaces one without.
func (c *collector) addOnce(r *logs.Request, kind, value string, context bool) {
	if g := c.byKey[groupKey{id(r.Scope), id(value), kind}]; g != nil && g.peer == r.IP && len(g.rows) > g.base {
		if last := &g.rows[len(g.rows)-1]; context && !last.context {
			*last = rotationCandidate(r, kind, 0, context)
		}
		return
	}
	c.add(r, kind, value, 0, context)
}

// maxSharedAttack is the most addresses that can share a specific attack
// request. More are a campaign or a common scanner payload.
const maxSharedAttack = 5

var (
	ipv4Literal = regexp.MustCompile(`(?:^|[^0-9.])((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?:[^0-9.]|$)`)
	tokenRun    = regexp.MustCompile(`[A-Za-z0-9]{12,}`)
)

// specificPayload reports a request that carries something of its sender's
// own: a public IP address, such as a download or callback server, or a long
// random token in the query, such as an out-of-band host name or a marker
// that one tool run generated. Public payloads such as ../../etc/passwd,
// ' OR 1=1 or the cloud metadata address reach a site from unrelated
// scanners alike, so they link nobody.
func specificPayload(path, query string) bool {
	uri := safe.Decode(path, false) + "?" + safe.Decode(query, true)
	for _, m := range ipv4Literal.FindAllStringSubmatch(uri, 8) {
		if a, err := netip.ParseAddr(m[1]); err == nil && a.IsGlobalUnicast() && !a.IsPrivate() {
			return true
		}
	}
	for _, run := range tokenRun.FindAllString(safe.Decode(query, true), 8) {
		digits := 0
		for _, c := range run {
			if c >= '0' && c <= '9' {
				digits++
			}
		}
		if digits >= 2 && len(run)-digits >= 2 {
			return true
		}
	}
	return false
}

// A repeated number, generic user agent, network prefix or proximity in
// time alone is insufficient. Numeric routes are handled separately.
func (c *collector) add(r *logs.Request, kind, value string, num uint64, context bool) {
	if _, err := netip.ParseAddr(r.IP); err != nil {
		return
	}
	if c.byKey == nil {
		if c.config == nil {
			c.config = DefaultConfig()
		}
		c.byKey = map[groupKey]*group{}
	}
	k := groupKey{id(r.Scope), id(value), kind}
	g := c.byKey[k]
	// The external sorter feeds one client at a time. Preserve the first
	// and most recent 128 examples per client so a noisy first address
	// cannot consume the full key before its peers are considered.
	if g != nil && len(g.rows) >= 1024 && !g.capped {
		removed := g.reservePeers()
		c.limited = true
		c.count -= removed
		if kind == "DISTRIBUTED-ENUM" {
			c.sequenceCount -= removed
		}
	}
	if g != nil && g.capped && g.peer == r.IP && len(g.rows)-g.base >= 256 {
		c.limited = true
		g.rows[g.base+128+g.next] = rotationCandidate(r, kind, num, context)
		g.next = (g.next + 1) % 128
		return
	}
	if c.count >= c.config.MaxCandidates || kind == "DISTRIBUTED-ENUM" && c.sequenceCount >= c.config.MaxNumeric ||
		g != nil && len(g.rows) >= 1024 || g == nil && len(c.byKey) >= c.config.MaxKeys {
		c.limited = true
		return
	}
	if g == nil {
		host, point := Scope(r)
		g = &group{host: host, point: point}
		c.byKey[k] = g
	}
	if g.peer != r.IP {
		g.peer = strings.Clone(r.IP)
		g.base = len(g.rows)
		g.next = 0
	}
	g.rows = append(g.rows, rotationCandidate(r, kind, num, context))
	c.count++
	if kind == "DISTRIBUTED-ENUM" {
		c.sequenceCount++
	}
}

func (g *group) addresses() int {
	seen := map[string]bool{}
	for _, row := range g.rows {
		seen[row.record.IP] = true
	}
	return len(seen)
}

// Compact only on saturation. Until then there is no sampling loss.
func (g *group) reservePeers() int {
	rows := g.rows
	g.rows = rows[:0]
	for start := 0; start < len(rows); {
		end := start + 1
		for end < len(rows) && rows[start].record.IP == rows[end].record.IP {
			end++
		}
		g.base = len(g.rows)
		if end-start > 256 {
			g.rows = append(g.rows, rows[start:start+128]...)
			g.rows = append(g.rows, rows[end-128:end]...)
		} else {
			g.rows = append(g.rows, rows[start:end]...)
		}
		start = end
	}
	clear(rows[len(g.rows):])
	g.capped = true
	return len(rows) - len(g.rows)
}

func taskIDs(r *logs.Request) []string {
	var found []string
	for _, text := range []string{r.URI(), r.Agent, r.User} {
		if strings.Contains(text, "%") {
			text = safe.Decode(text, false)
		}
		if !couldBeTask(text) {
			continue
		}
		for _, m := range intent.FindAllStringSubmatch(text, 4) {
			value := strings.ToLower(m[1])
			if !slices.Contains(found, value) {
				found = append(found, value)
			}
		}
	}
	return found
}

func numericPath(path string) (string, uint64, bool) {
	i := strings.LastIndexByte(path, '/')
	if i < 1 || i == len(path)-1 || len(path)-i > 19 {
		return "", 0, false
	}
	x := path[i+1:]
	if x[0] < '0' || x[0] > '9' {
		return "", 0, false
	}
	n, err := strconv.ParseUint(x, 10, 64)
	return path[:i], n, err == nil
}

func (c *collector) groups() []Rotation {
	out := []Rotation{}
	for k, g := range c.byKey {
		if len(g.rows) < 2 {
			continue
		}
		slices.SortFunc(g.rows, func(a, b candidate) int {
			return cmp.Or(a.record.Time.Compare(b.record.Time), cmp.Compare(a.order, b.order))
		})
		ranges := [][]candidate{g.rows}
		if k.kind == "DISTRIBUTED-ENUM" {
			ranges = numericRanges(g.rows)
		}
		if k.kind == "SHARED-ATTACK" && g.addresses() > maxSharedAttack {
			continue
		}
		for _, rows := range ranges {
			out = g.appendMatches(out, k.kind, rows)
		}
	}
	slices.SortFunc(out, func(a, b Rotation) int {
		return cmp.Or(
			cmp.Compare(priority(b.Priority), priority(a.Priority)),
			cmp.Compare(priority(b.Severity), priority(a.Severity)),
			cmp.Compare(len(b.Addresses), len(a.Addresses)), a.First.Compare(b.First),
			strings.Compare(a.Rule, b.Rule), strings.Compare(a.Application, b.Application),
			strings.Compare(a.Point, b.Point), strings.Compare(a.Evidence[0].Where, b.Evidence[0].Where),
			slices.Compare(a.Addresses, b.Addresses), a.Last.Compare(b.Last),
			cmp.Compare(a.Requests, b.Requests), strings.Compare(a.Reason, b.Reason),
		)
	})
	// Two task numbers in a single request can support the same episode.
	return slices.CompactFunc(out, func(a, b Rotation) bool {
		return a.Rule == b.Rule && a.Application == b.Application && a.Point == b.Point && a.First == b.First && a.Last == b.Last && slices.Equal(a.Addresses, b.Addresses) && a.Evidence[0].Where == b.Evidence[0].Where
	})
}

func (g *group) appendMatches(out []Rotation, kind string, rows []candidate) []Rotation {
	window := 24 * time.Hour
	var search *distributedSearch
	switch kind {
	case "DISTRIBUTED-ENUM", "DISTRIBUTED-AUTH":
		if len(rows) < 12 {
			return out
		}
		search = newDistributedSearch(rows)
		window = 10 * time.Minute
	case "SHARED-PROBE":
		window = 10 * time.Minute
	case "SHARED-SHELL", "SHARED-ATTACK":
		window = 7 * 24 * time.Hour
	}
	for start, end := 0, 0; start < len(rows)-1; {
		for end < len(rows) && rows[end].record.Time.Sub(rows[start].record.Time) <= window {
			end++
		}
		stop := end
		var counts distribution
		if search != nil {
			stop, counts = search.longest(kind, start, end)
			if stop == start {
				start++
				continue
			}
		}
		if incident, ok := g.matchGroup(kind, rows[start:stop], counts); ok {
			incident.Application, incident.Point = g.host, g.point
			out = append(out, incident)
			start = stop
		} else if end == len(rows) {
			// Removing rows cannot rescue a failed shared-marker rule.
			break
		} else {
			start++
		}
	}
	return out
}

// Three full cycles, one fixed cadence and consecutive IDs suggest a
// worker pool. This can change urgency but never suppresses the finding.
func regularBatch(rows []candidate, peers int) bool {
	if peers < 3 || len(rows) < 3*peers || rows[0].batchClient == (key{}) {
		return false
	}
	gap := rows[1].record.Time.Sub(rows[0].record.Time)
	if gap <= 0 {
		return false
	}
	for i := 1; i < len(rows); i++ {
		r := &rows[i]
		if r.batchClient != rows[0].batchClient || r.number != rows[i-1].number+1 ||
			r.record.Time.Sub(rows[i-1].record.Time) != gap || r.record.IP != rows[i%peers].record.IP {
			return false
		}
	}
	return true
}

// Distributed groups have already passed the rolling window checks.
func (g *group) matchGroup(kind string, rows []candidate, counts distribution) (Rotation, bool) {
	var out Rotation
	if len(rows) < 2 || kind == "DISTRIBUTED-ENUM" && len(rows) < 12 {
		return out, false
	}
	peers := map[string]int{}
	strong := false
	for _, row := range rows {
		peers[row.record.IP]++
		strong = strong || row.context
	}
	if len(peers) < 2 {
		return out, false
	}
	out.Rule, out.Severity = kind, medium
	switch kind {
	case "DISTRIBUTED-ENUM":
		out.Reason = fmt.Sprintf("%d distinct numeric IDs on one route with %d address changes within ten minutes. Check object access decisions and shared proxies.", counts.distinct, counts.changes)
		out.Severity = high
	case "DISTRIBUTED-AUTH":
		out.Reason = "At least twelve interleaved login refusals used the same non-browser client and route in ten minutes. Compare with identity logs and shared service clients."
		out.Severity = high
	case "SHARED-PROBE":
		if len(peers) < 3 || !strong {
			return out, false
		}
		out.Reason = "At least three addresses sent the same unusual request with the same client in ten minutes. Check for coordinated scanners."
	case "SHARED-SCRIPT":
		if !strong {
			return out, false
		}
		out.Reason = "Multiple addresses requested the same numbered server script within 24 hours, including a 2xx response. Check deployment records."
	case "SHARED-SHELL":
		out.Reason = "Several addresses got a 2xx with a body from the same rarely used server script within seven days, in an upload or temporary folder or with a matching request. Check the script for a web shell and compare the requests' parameters."
		out.Severity = high
	case "SHARED-ATTACK":
		if !strong {
			return out, false
		}
		out.Reason = "Two to five addresses sent the same matching request within seven days, with the same public address or random token, and at least one got a 2xx with a body. A payload of one sender's own can be reused from another address. Treat the group as a lead and compare each address's other activity."
		out.Severity = medium
	case "SHARED-INTENT":
		if !strong {
			return out, false
		}
		out.Reason = "Addresses shared a task-like marker within 24 hours and at least one request had independent testing context. Verify the original marker and authorized activity."
		out.Severity = high
	default:
		return out, false
	}
	out.Responses = make(map[string]int)
	// Prefer an example that actually proves the required context,
	// even when that peer's first request was unremarkable.
	type sample struct {
		index  int
		weight int
	}
	seen := map[string]sample{}
	for _, row := range rows {
		ip := row.record.IP
		if (kind == "DISTRIBUTED-ENUM" || kind == "DISTRIBUTED-AUTH") && peers[ip] < 2 {
			continue
		}
		if row.record.EdgeAction == "block" {
			out.Blocked++
		}
		if row.record.OriginStatus > 0 {
			out.OriginResponses++
		}
		out.Responses[row.record.Outcome]++
		if out.Requests == 0 {
			out.First = row.record.Time
		}
		out.Last = row.record.Time
		out.Requests++
		// Context wins first. Among equivalent examples prefer a
		// non-block, so mixed outcomes do not appear fully blocked.
		weight := 0
		if row.context {
			weight += 2
		}
		if row.record.EdgeAction != "block" || row.record.OriginStatus > 0 {
			weight++
		}
		if prior, ok := seen[ip]; !ok {
			seen[ip] = sample{len(out.Evidence), weight}
			out.Addresses = append(out.Addresses, ip)
			out.Evidence = append(out.Evidence, row.record)
		} else if weight > prior.weight {
			out.Evidence[prior.index] = row.record
			seen[ip] = sample{prior.index, weight}
		}
	}
	// Blocking affects the urgency of the group, even when the pattern is strong.
	out.Priority, out.SeverityReason = out.Severity, out.Reason
	switch {
	case out.Blocked == out.Requests && out.OriginResponses == 0:
		out.Priority = low
		out.Reason += " All recorded requests were blocked at the edge."
	case kind == "DISTRIBUTED-ENUM" && !g.capped && out.Requests == len(rows) && regularBatch(rows, len(out.Addresses)):
		out.BatchPattern = true
		out.Priority = medium
		out.Reason = fmt.Sprintf("Consecutive IDs, HTTP 200 responses and the same clients taking turns every %s fit a scheduled batch job. Verify the worker pool and object access logs. Automation alone cannot establish authorization.", rows[1].record.Time.Sub(rows[0].record.Time))
	}
	slices.Sort(out.Addresses)
	return out, kind != "DISTRIBUTED-ENUM" && kind != "DISTRIBUTED-AUTH" || len(out.Addresses) >= 3
}

func couldBeTask(s string) bool {
	for i := 0; i+4 < len(s); i++ {
		switch s[i] {
		case 'i', 'I':
			if s[i+1] >= '0' && s[i+1] <= '9' {
				return true
			}
		case 'z', 'Z':
			if s[i+1] == 'z' || s[i+1] == 'Z' {
				return true
			}
		}
	}
	return false
}
