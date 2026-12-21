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
	// merged tallies the observations this one stands for, when a rule
	// keeps only some observations of an address.
	merged *tally
}

type tally struct {
	requests, blocked, origin int
	first, last               time.Time
	outcomes                  map[string]int
}

// with counts one more observation.
func (t *tally) with(at time.Time, edgeAction string, originStatus int, outcome string) *tally {
	if t == nil {
		t = &tally{first: at, outcomes: map[string]int{}}
	}
	t.requests++
	t.first, t.last = minTime(t.first, at), maxTime(t.last, at)
	if edgeAction == "block" {
		t.blocked++
	}
	if originStatus > 0 {
		t.origin++
	}
	t.outcomes[outcome]++
	return t
}

type groupKey struct {
	app, value key
	kind       string
}
type group struct {
	host, point string
	peer        string
	base, next  int
	// peers counts the addresses fed, which arrive one at a time.
	peers int
	// campaign marks a payload sent by too many addresses to link any.
	capped, campaign bool
	// only lists every client that got a body from a script, when a
	// group may link nobody else.
	only []key
	rows []candidate
}
type collector struct {
	config               *Config
	byKey                map[groupKey]*group
	count, sequenceCount int
	// The rules that link addresses through a script or a payload have
	// budgets of their own, so a scanner's many requests leave room for
	// the other rules: linkKeys and linkCount count their keys and
	// observations. linkNew counts the new keys of linkPeer, by rule.
	linkKeys, linkCount int
	linkNew             [2]int
	linkPeer            string
	limited             bool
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

// addDaily keeps one observation of each address and value per UTC day
// and counts the address's other ones that day with it, sparing the shared
// candidate budget for rules that only need to know when an address took
// part. Past maxDailyRows days, the last observation counts the address's
// later ones too, so a group never needs trimming and its counts stay
// exact. The sorter feeds one client at a time, in time order. The first
// observation with context takes the place of one without.
func (c *collector) addDaily(r *logs.Request, kind, value string, context bool) *group {
	g := c.byKey[groupKey{id(r.Scope), id(value), kind}]
	if g != nil && g.campaign {
		return g
	}
	if g != nil && g.peer == r.IP && len(g.rows) > g.base {
		if last := &g.rows[len(g.rows)-1]; sameDay(last.record.Time, r.Time) || len(g.rows)-g.base >= maxDailyRows {
			if context && !last.context {
				merged := last.merged.with(last.record.Time, last.record.EdgeAction, last.record.OriginStatus, last.record.Outcome)
				*last = rotationCandidate(r, kind, 0, context)
				last.merged = merged
			} else {
				last.merged = last.merged.with(r.Time, r.EdgeAction, r.Origin(), outcome(r))
			}
			return g
		}
	}
	// An address with many scripts or specific payloads is a scanner
	// spraying requests or making a new token for each, which links
	// nobody. Keep its first ones.
	if g == nil {
		rule := 0
		if kind == "SHARED-ATTACK" {
			rule = 1
		}
		if c.linkPeer != r.IP {
			c.linkPeer, c.linkNew = strings.Clone(r.IP), [2]int{}
		}
		if c.linkNew[rule] >= maxLinksPerAddress {
			return nil
		}
		c.linkNew[rule]++
	}
	g = c.add(r, kind, value, 0, context)
	if g != nil && kind == "SHARED-ATTACK" && g.peers > maxSharedAttack {
		c.linkCount -= len(g.rows)
		g.rows, g.campaign = nil, true
	}
	return g
}

// links reports the rules that keep daily observations and have budgets
// of their own.
func links(kind string) bool { return kind == "SHARED-SHELL" || kind == "SHARED-ATTACK" }

func sameDay(a, b time.Time) bool {
	return a.UTC().Truncate(24 * time.Hour).Equal(b.UTC().Truncate(24 * time.Hour))
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// maxSharedAttack is the most addresses that can share a specific attack
// request. More are a campaign or a common scanner payload.
// maxLinksPerAddress is the most scripts, and specific payloads, kept from
// one address. maxDailyRows is the most days of one address that a group
// keeps apart: with at most rareClients or maxSharedAttack addresses, a
// group stays below the 1024 rows that would make add trim it.
const (
	maxSharedAttack    = 5
	maxLinksPerAddress = 32
	maxDailyRows       = 128
)

// Addresses that payloads from unrelated senders share: public DNS
// resolvers and ranges reserved for documentation, testing and carrier
// networks.
var sharedAddresses = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("1.1.1.1/32"), netip.MustParsePrefix("1.0.0.1/32"),
	netip.MustParsePrefix("8.8.8.8/32"), netip.MustParsePrefix("8.8.4.4/32"),
	netip.MustParsePrefix("9.9.9.9/32"), netip.MustParsePrefix("149.112.112.112/32"),
	netip.MustParsePrefix("208.67.222.222/32"), netip.MustParsePrefix("208.67.220.220/32"),
}

// specificPayload reports a request that carries something of its sender's
// own: a public IPv4 address, such as a download or callback server, or a
// random token in a query value, such as an out-of-band host name or a
// marker that one tool run generated. Public payloads such as
// ../../etc/passwd, ' OR 1=1 or the cloud metadata address reach a site
// from unrelated scanners alike, so they link nobody.
func specificPayload(path, query string) bool {
	if ownAddress(safe.Decode(path, false)) {
		return true
	}
	for rest := query; rest != ""; {
		var part string
		part, rest, _ = strings.Cut(rest, "&")
		name, value, found := strings.Cut(part, "=")
		if !found {
			value = name
		}
		value = safe.Decode(value, true)
		// A bare value, such as a version or a session token, is what
		// the site gave every visitor. A payload has more than that.
		if ownAddress(value) || !plain(value) && randomRun(value) {
			return true
		}
	}
	return false
}

// ownAddress reports a public IPv4 address standing alone in s that
// unrelated senders do not share.
func ownAddress(s string) bool {
	for i := 0; i < len(s); {
		j, dots := i, 0
		for ; j < len(s) && (isDigit(s[j]) || s[j] == '.'); j++ {
			if s[j] == '.' {
				dots++
			}
		}
		if j == i {
			i++
			continue
		}
		if dots == 3 && j-i <= 15 {
			if a, err := netip.ParseAddr(s[i:j]); err == nil && a.IsGlobalUnicast() && !a.IsPrivate() &&
				!slices.ContainsFunc(sharedAddresses, func(p netip.Prefix) bool { return p.Contains(a) }) {
				return true
			}
		}
		i = j
	}
	return false
}

func plain(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; !isDigit(c) && !isLetter(c) && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// randomRun reports a run of 12 or more letters and digits that alternate
// at least three times, as generated tokens and hexadecimal markers do. A
// word with a number, such as HelloThinkPHP21, is part of a public payload.
func randomRun(s string) bool {
	for i := 0; i < len(s); {
		j, changes := i, 0
		for ; j < len(s) && (isDigit(s[j]) || isLetter(s[j])); j++ {
			if j > i && isDigit(s[j]) != isDigit(s[j-1]) {
				changes++
			}
		}
		if j-i >= 12 && changes >= 3 {
			return true
		}
		i = max(j, i+1)
	}
	return false
}

func isDigit(c byte) bool  { return c >= '0' && c <= '9' }
func isLetter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }

// A repeated number, generic user agent, network prefix or proximity in
// time alone is insufficient. Numeric routes are handled separately.
func (c *collector) add(r *logs.Request, kind, value string, num uint64, context bool) *group {
	if _, err := netip.ParseAddr(r.IP); err != nil {
		return nil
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
		if links(kind) {
			c.linkCount -= removed
		} else {
			c.count -= removed
		}
		if kind == "DISTRIBUTED-ENUM" {
			c.sequenceCount -= removed
		}
	}
	if g != nil && g.capped && g.peer == r.IP && len(g.rows)-g.base >= 256 {
		c.limited = true
		g.rows[g.base+128+g.next] = rotationCandidate(r, kind, num, context)
		g.next = (g.next + 1) % 128
		return g
	}
	if c.full(kind, g == nil) || kind == "DISTRIBUTED-ENUM" && c.sequenceCount >= c.config.MaxNumeric ||
		g != nil && len(g.rows) >= 1024 {
		c.limited = true
		return nil
	}
	if g == nil {
		host, point := Scope(r)
		g = &group{host: host, point: point}
		c.byKey[k] = g
		if links(kind) {
			c.linkKeys++
		}
	}
	if g.peer != r.IP {
		g.peer = strings.Clone(r.IP)
		g.base = len(g.rows)
		g.next = 0
		g.peers++
	}
	g.rows = append(g.rows, rotationCandidate(r, kind, num, context))
	if links(kind) {
		c.linkCount++
	} else {
		c.count++
	}
	if kind == "DISTRIBUTED-ENUM" {
		c.sequenceCount++
	}
	return g
}

// full reports whether another observation, and with key a new key, of
// this kind would exceed its budget. The linking rules get a further
// quarter of each budget.
func (c *collector) full(kind string, key bool) bool {
	if links(kind) {
		return c.linkCount >= c.config.MaxCandidates/4 || key && c.linkKeys >= c.config.MaxKeys/4
	}
	return c.count >= c.config.MaxCandidates || key && len(c.byKey)-c.linkKeys >= c.config.MaxKeys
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
		found = textTasks(found, text)
	}
	return found
}

// textTasks adds the task-like markers of one text that found lacks.
func textTasks(found []string, text string) []string {
	if strings.Contains(text, "%") {
		text = safe.Decode(text, false)
	}
	if !couldBeTask(text) {
		return found
	}
	for _, m := range intent.FindAllStringSubmatch(text, 4) {
		value := strings.ToLower(m[1])
		if !slices.Contains(found, value) {
			found = append(found, value)
		}
	}
	return found
}

// taskIDs finds the markers of a request as the package function does, and
// reads each distinct client label once.
func (a *Analyzer) taskIDs(r *logs.Request) []string {
	found := textTasks(nil, r.URI())
	agent, ok := a.agentTasks[r.Agent]
	if !ok {
		agent = textTasks(nil, r.Agent)
		if len(r.Agent) <= 512 {
			if a.agentTasks == nil || len(a.agentTasks) >= 4096 {
				a.agentTasks = make(map[string][]string)
			}
			a.agentTasks[strings.Clone(r.Agent)] = agent
		}
	}
	for _, t := range agent {
		if !slices.Contains(found, t) {
			found = append(found, t)
		}
	}
	return textTasks(found, r.User)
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
	// subjects holds what each group shares, the script or payload, to
	// find a group that another one already explains.
	var subjects []groupKey
	shells := map[groupKey][]Rotation{}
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
		start := len(out)
		for _, rows := range ranges {
			out = g.appendMatches(out, k.kind, rows)
		}
		subject := groupKey{k.app, k.value, ""}
		for range out[start:] {
			subjects = append(subjects, subject)
		}
		if k.kind == "SHARED-SHELL" {
			shells[subject] = slices.Clone(out[start:])
		}
	}
	// A shell group says all that a numbered-script group of the same
	// script and addresses at the same time says.
	kept := out[:0]
	for i, r := range out {
		if r.Rule != "SHARED-SCRIPT" || !slices.ContainsFunc(shells[subjects[i]], r.within) {
			kept = append(kept, r)
		}
	}
	out = kept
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

// within reports a group whose addresses all belong to g and whose time
// overlaps g's.
func (r Rotation) within(g Rotation) bool {
	return !r.First.After(g.Last) && !g.First.After(r.Last) &&
		!slices.ContainsFunc(r.Addresses, func(a string) bool { return !slices.Contains(g.Addresses, a) })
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
		// A group of these continues while each use comes within seven
		// days of the latest one before it, counted ones included, so a
		// script or payload in use for weeks is one lead. A window the
		// other rules test lies within one run.
		reach := time.Time{}
		for start, end := 0, 0; end <= len(rows); end++ {
			if end == len(rows) || end > start && rows[end].record.Time.Sub(reach) > 7*24*time.Hour {
				if incident, ok := g.matchGroup(kind, rows[start:end], distribution{}); ok {
					incident.Application, incident.Point = g.host, g.point
					out = append(out, incident)
				}
				start = end
			}
			if end < len(rows) {
				if end == start {
					reach = time.Time{}
				}
				reach = maxTime(reach, rows[end].lastUse())
			}
		}
		return out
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
		if !g.answeredOnly(peers) {
			return out, false
		}
		out.Reason = "Several addresses got a 2xx with a body from the same rarely used server script, in uses no more than seven days apart, in an upload or temporary folder or with commands in the requests. Check the script for a web shell and compare the requests' parameters."
		out.Severity = high
	case "SHARED-ATTACK":
		if !strong {
			return out, false
		}
		out.Reason = "Two to five addresses sent the same matching request, no more than seven days apart, with the same public address or random token, and at least one got a 2xx with a body. A payload of one sender's own can be reused from another address. Treat the group as a lead and compare each address's other activity."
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
		out.First, out.Last = minTime(out.First, row.record.Time), maxTime(out.Last, row.record.Time)
		out.Requests++
		if m := row.merged; m != nil {
			out.First, out.Last = minTime(out.First, m.first), maxTime(out.Last, m.last)
			out.Requests += m.requests
			out.Blocked += m.blocked
			out.OriginResponses += m.origin
			for outcome, n := range m.outcomes {
				out.Responses[outcome] += n
			}
		}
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

// lastUse is the time of the latest observation that row stands for.
func (row *candidate) lastUse() time.Time {
	if row.merged != nil {
		return maxTime(row.record.Time, row.merged.last)
	}
	return row.record.Time
}

// answeredOnly reports whether every client that got a body from the
// script, when the group lists them, is one of the peers.
func (g *group) answeredOnly(peers map[string]int) bool {
	answered := 0
	for ip := range peers {
		if slices.Contains(g.only, id(ip)) {
			answered++
		}
	}
	return answered == len(g.only)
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
