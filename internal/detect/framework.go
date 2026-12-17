package detect

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/lucidbit/argus-scan/internal/frameworks"
	"github.com/lucidbit/argus-scan/internal/safe"
)

func (m *marker) describe() string {
	sample := m.examples[0].Agent
	if m.URL {
		sample = m.examples[0].URI
	}
	noun := "requests"
	if m.count == 1 {
		noun = "request"
	}
	return fmt.Sprintf("%s (%s, %d %s)", safe.Text(m.What), safe.Limit(sample, 60), m.count, noun)
}

func (v *Visit) addMarkers(markers []*marker) {
	slices.SortStableFunc(markers, func(a, b *marker) int {
		if a.Level != b.Level {
			return frameworks.Strength(a.Level) - frameworks.Strength(b.Level)
		}
		return b.count - a.count
	})
	for _, hit := range markers {
		ev := Evidence{safe.Text(hit.Name), hit.Level, hit.describe(), safe.Text(hit.Plain), hit.examples}
		if ev.Level == frameworks.Likely && v.Verdict != Agent {
			ev.Level = frameworks.Hint
			ev.What += ", but this address attacked too little to tell"
		}
		v.add(ev)
	}
}

func (v *Visit) add(ev Evidence) {
	if ev.Level == frameworks.Hint {
		v.Hints = append(v.Hints, ev)
		return
	}
	v.Evidence = append(v.Evidence, ev)
	v.summarizeEvidence()
}

func (v *Visit) summarizeEvidence() {
	slices.SortStableFunc(v.Evidence, func(a, b Evidence) int { return frameworks.Strength(a.Level) - frameworks.Strength(b.Level) })
	var names []string
	for _, e := range v.Evidence {
		if !slices.Contains(names, e.Name) {
			names = append(names, e.Name)
		}
	}
	v.Framework = strings.Join(names, " and ")
	v.Level = v.Evidence[0].Level
}

// Observed request sequences from BaaRai/ARTEX @76f8125,
// server/target_fingerprint.go:120-155 and enrich/enrich.go:83-94.
var goClient = regexp.MustCompile(`^Go-http-client/[12]\.[01]$`)
var enrichAgent = regexp.MustCompile(`(?i)^(?:artex|scopeweaver|antifox)-enrich/`)
var startPaths = []string{"/login", "/signup", "/app", "/docs"}

const (
	startWhat   = "ARTEX's start-of-task probe, which its code sends, not its model: "
	startPlain  = "ARTEX's code checked the site just before the attack began"
	enrichWhat  = "ARTEX's enrich probe, which its code sends once for each new URL the agent records: "
	enrichPlain = "ARTEX's code re-checked each new page the attack found"
)

// Probe can be held for a later cross-address match. Only sanitized
// examples are retained after finishing a visit.
type Probe struct {
	ip, scope   string
	time        time.Time
	description string
	examples    []Example
	indices     []int
}

func taskStart(events []event) *Probe {
	first := events[0]
	if first.Method != "GET" || !goClient.MatchString(first.Agent) || first.HasReferer() {
		return nil
	}
	var hops, heads []int
	repeats := 0
	for i, r := range events {
		if !goClient.MatchString(r.Agent) {
			continue
		}
		if r.Method == "GET" && !r.HasReferer() && r.URI() == first.URI() {
			repeats++
		}
		if r.Time.Sub(first.Time) > 4*time.Second {
			continue
		}
		if r.Method == "GET" && r.HasReferer() && len(hops) < 3 {
			hops = append(hops, i)
		}
		if r.Method == "HEAD" {
			heads = append(heads, i)
		}
	}
	if repeats > 3 {
		return nil
	}
	if len(heads) < 2 || len(heads) > len(startPaths) {
		heads = nil
	}
	for j, i := range heads {
		if events[i].Path != startPaths[j] {
			heads = nil
			break
		}
	}
	if len(hops)+len(heads) == 0 {
		return nil
	}
	p := &Probe{ip: safe.Redact(first.IP), scope: first.Scope, time: first.Time, description: "a Go client asked for " + safe.Redact(first.URI())}
	p.indices = append([]int{0}, hops...)
	p.indices = append(p.indices, heads...)
	for _, i := range p.indices {
		p.examples = append(p.examples, example(&events[i]))
	}
	if len(hops) > 0 {
		var paths []string
		for _, i := range hops {
			paths = append(paths, safe.Redact(events[i].Path))
		}
		p.description += " and followed the redirect to " + strings.Join(paths, ", then ") + ", with Go's Referer " + safe.Redact(events[hops[0]].Referer)
	}
	if len(heads) > 0 {
		p.description += ", then sent HEAD " + strings.Join(startPaths[:len(heads)], ", ")
	}
	return p
}

func (v *Visit) addProbes(start *Probe, events []event) {
	var probes []event
	firstUse := map[string]time.Time{}
	began := false
	for i, r := range events {
		if start != nil && slices.Contains(start.indices, i) {
			continue
		}
		if !began && start != nil {
			gap := r.Time.Sub(start.time)
			if gap >= 5*time.Second && gap <= 5*time.Minute {
				v.add(Evidence{"ARTEX", frameworks.Likely, startWhat + seconds(gap.Seconds()) + " before the attack began, " + start.description, startPlain, start.examples})
			}
			began = true
		}
		if goClient.MatchString(r.Agent) || enrichAgent.MatchString(r.Agent) {
			probes = append(probes, r)
		} else if _, ok := firstUse[r.URI()]; !ok {
			firstUse[r.URI()] = r.Time
		}
	}
	if len(probes) < 3 {
		return
	}
	last := map[string]time.Time{}
	perSecond := map[int64]int{}
	peak, used, redirects := 0, 0, 0
	var examples []Example
	for _, r := range probes {
		if r.Method != "GET" || r.HasReferer() {
			return
		}
		uri := r.URI()
		if prev, ok := last[uri]; ok && r.Time.Sub(prev) < 5*time.Minute {
			return
		}
		last[uri] = r.Time
		if t, ok := firstUse[uri]; ok && t.Before(r.Time) {
			used++
		}
		sec := r.Time.Unix()
		perSecond[sec]++
		peak = max(peak, perSecond[sec])
		switch r.Status {
		case 301, 302, 303, 307, 308:
			redirects++
		}
		if len(examples) < 3 {
			examples = append(examples, example(&r))
		}
	}
	if peak < 3 || 2*used < len(probes) {
		return
	}
	what := fmt.Sprintf("%s%d single GETs from %s, %d of them in one second, %d on URLs the attack had already used, with no Referer", enrichWhat, len(probes), examples[0].Agent, peak, used)
	if redirects > 0 {
		word := "redirect"
		if redirects > 1 {
			word += "s"
		}
		what += fmt.Sprintf(" and %d %s not followed", redirects, word)
	}
	v.add(Evidence{"ARTEX", frameworks.Likely, what, enrichPlain, examples})
}

// Link adds a timing clue only. Sharing a private network does not
// establish the identity of an independent client.
func Link(visits []*Visit, probes []*Probe) error {
	// Many addresses in one window can multiply a small input into an
	// unbounded number of copies in the report. Charge each mention.
	remaining := int64(64 << 20)
	slices.SortStableFunc(probes, func(a, b *Probe) int {
		if d := a.time.Compare(b.time); d != 0 {
			return d
		}
		return strings.Compare(a.ip, b.ip)
	})
	for _, v := range visits {
		if v.Verdict != Agent || v.coarseTime {
			continue
		}
		first := sort.Search(len(probes), func(i int) bool { return v.First.Sub(probes[i].time) <= 5*time.Minute })
		for _, p := range probes[first:] {
			gap := v.First.Sub(p.time)
			if gap < 5*time.Second {
				break
			}
			if v.Scope != p.scope || v.IP == p.ip {
				continue
			}
			remaining -= p.Weight()
			if remaining < 0 {
				return errors.New("cross-address evidence exceeds the reporting budget")
			}
			what := fmt.Sprintf("%s sent what looks like ARTEX's start-of-task probe %s before this address started: %s. Timing alone cannot link the clients", p.ip, seconds(gap.Seconds()), p.description)
			v.add(Evidence{"ARTEX", frameworks.Hint, what, "", p.examples})
		}
	}
	return nil
}
