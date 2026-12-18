package detect

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/lucidbit/argus-scan/internal/exploits"
	"github.com/lucidbit/argus-scan/internal/frameworks"
	"github.com/lucidbit/argus-scan/internal/logs"
	"github.com/lucidbit/argus-scan/internal/safe"
)

// Assess takes one nonempty, time-ordered visit from a single address.
// Other visits only contribute framework evidence, never an agent verdict.
func (e *Engine) Assess(reqs []Request) (*Visit, *Probe) {
	v, p, _ := e.Inspect(reqs, true)
	return v, p
}

const minAttackMatches = 3

// Attribution requires independent request matches in one complete visit.
// A label, a timing hint from a different client, or account activity alone
// cannot turn an incident into an attributed attack.
func (v *Visit) Attribution(matched int) Attribution {
	if v == nil || v.Segment || v.Verdict != Agent || matched < minAttackMatches {
		return Attribution{Association: Unattributed}
	}
	a := Attribution{Association: SuspectedAgent, Framework: v.Framework, AgentConfidence: v.Confidence}
	if v.Framework == "ARTEX" {
		a.Association = SuspectedARTEX
	}
	if len(v.Evidence) > 0 && len(v.Evidence[0].Examples) > 0 {
		first := v.Evidence[0]
		basis := "a framework signature"
		if first.Level == frameworks.Confirmed {
			basis = "a self-reported framework label"
		} else if !v.named {
			basis = "an ARTEX probe sequence"
		}
		a.AttributionReason = fmt.Sprintf("%d requests matched attack patterns. Argus found %s at %s.", matched, basis, first.Examples[0].Where)
	} else {
		a.AttributionReason = fmt.Sprintf("The visit included %d matching requests and %d bursts with irregular pauses.", matched, v.Timing.Bursts)
	}
	return a
}

// Inspect snapshots the request matches before the visit model adds any
// account activity. Expanded reports also retain clues and exposure details.
func (e *Engine) Inspect(reqs []Request, expanded bool) (*Visit, *Probe, []Observation) {
	events, markers := e.annotate(reqs, expanded || len(reqs) >= minAttackMatches)
	observed := make([]Observation, len(events))
	matched := 0
	for i, r := range events {
		observed[i] = Observation{Kinds: r.kinds, Family: r.client.Family, ClientType: r.client.Kind, Account: r.function, Marker: r.marker, ARTEX: r.artex, Exploits: r.exploits}
		if len(r.kinds) > 0 {
			matched++
		}
	}
	if !expanded && matched < minAttackMatches {
		return &Visit{Requests: len(reqs), AttackRequests: matched}, nil, observed
	}
	v, p := assessVisit(reqs, events, markers, expanded)
	return v, p, observed
}

type Observation struct {
	Kinds                       []string
	Family, ClientType, Account string
	Marker                      bool
	ARTEX                       *frameworks.ARTEXMarker
	Exploits                    []exploits.Hit
}

// The agent model uses a visit-level account feature. It is not an
// independent request match and must never corroborate a signup in triage.
func markAccountActivity(events []event) {
	var calls int
	var first string
	var multiple bool
	for _, ev := range events {
		if ev.function != "" {
			calls++
			if first == "" {
				first = ev.function
			}
			multiple = multiple || first != ev.function
		}
	}
	if calls >= 5 && multiple {
		for i := range events {
			if events[i].function != "" {
				events[i].abuse = true
				events[i].kinds = append(events[i].kinds, "account-abuse")
			}
		}
	}
}

func assessVisit(reqs []Request, events []event, markers []*marker, expanded bool) (*Visit, *Probe) {
	markAccountActivity(events)
	v := &Visit{Scope: reqs[0].Scope, Application: safe.Text(reqs[0].Host), Point: safe.Text(reqs[0].Point), IP: safe.Redact(reqs[0].IP), Private: logs.Local(reqs[0].IP), First: reqs[0].Time, Last: reqs[len(reqs)-1].Time, Requests: len(reqs)}
	var attacks []*event
	for i := range events {
		if events[i].Precision == "minute" {
			v.coarseTime = true
		}
		if len(events[i].kinds) > 0 {
			attacks = append(attacks, &events[i])
		}
	}
	v.AttackRequests = len(attacks)
	// Minute stamps cannot resolve the gaps used by the agent model.
	// Directly recorded labels are still available.
	var start *Probe
	if !v.coarseTime {
		start = taskStart(events)
	}
	// A visit with no attack evidence can still supply an explicit label
	// or a clue linking a task start to another address.
	if len(attacks) == 0 && !slices.ContainsFunc(markers, func(h *marker) bool { return h.Level == frameworks.Confirmed }) {
		return v, start
	}
	groups, families := clients(v, events)
	kinds := attackKinds(attacks)
	v.Kinds = kinds.values
	var own, ownAttacks, automated []*event
	var functions counts
	var probePath string
	abuse := 0
	for i := range events {
		r := &events[i]
		if probePath == "" && notFoundProbe.MatchString(r.Path) {
			probePath = safe.Redact(r.Path)
		}
		if r.browsing {
			continue
		}
		if len(r.kinds) > 0 {
			automated = append(automated, r)
		}
		if !r.own() {
			continue
		}
		own = append(own, r)
		if len(r.kinds) > 0 {
			ownAttacks = append(ownAttacks, r)
		}
		if r.abuse {
			functions.add(r.function)
			abuse++
		}
	}
	if !v.coarseTime {
		v.Timing, _ = rhythm(own)
	}
	v.Variation = variations(ownAttacks)
	t := v.Timing
	oneRun := v.Last.Sub(v.First) <= 24*time.Hour
	autoKinds := attackKinds(automated)
	minAttacks := minAttackMatches
	if t.Bursts < 5 {
		minAttacks = 10
	}
	eligible := oneRun && v.AutomatedShare >= .5
	loop := eligible && t.Loop && len(ownAttacks) >= minAttacks && len(autoKinds.keys) >= 2 && (v.Variation.Requests >= 2 || abuse > 0)
	steady := eligible && !loop && t.Bursts >= 30 && t.ThinkShare >= .8 && t.Median <= 30 && t.Spread >= minSpread &&
		len(ownAttacks) >= 10 && len(autoKinds.keys) >= 3 && (v.Variation.Requests >= 5 || abuse >= 10)
	var strongest *marker
	for _, hit := range markers {
		if hit.Level != frameworks.Hint && (strongest == nil || strongest.count < hit.count) {
			strongest = hit
		}
	}
	v.named = strongest != nil && len(attacks) >= minAttackMatches
	samples := ownAttacks
	if len(samples) == 0 {
		samples = attacks
	}
	switch {
	case v.named || loop || steady:
		v.Verdict = Agent
		v.Confidence = "medium"
		if v.named || loop && (len(families) >= 2 || probePath != "") {
			v.Confidence = "high"
		}
		if !expanded {
			break
		}
		if v.named {
			v.reason("Sent %s", strongest.describe())
		}
		if loop || steady {
			v.explainTiming()
			var tools []string
			for _, r := range automated {
				if r.client.Kind == "attack-tool" {
					tools = append(tools, FamilyName(r.client.Family))
				}
			}
			v.explainAttacks(len(automated), autoKinds, uniqueSorted(tools), len(automated)-len(ownAttacks))
		} else {
			v.explainAttacks(len(attacks), kinds, nil, 0)
		}
		if (loop || steady) && v.Variation.Requests >= 2 {
			v.reason("Sent %d different matching requests to %s", v.Variation.Requests, safe.Redact(v.Variation.Endpoint))
		}
		if abuse > 0 {
			v.reason("Used %d of the site's account or coupon functions %d times (%s), though access logs do not keep the bodies that show what each request sent", len(functions.keys), abuse, strings.Join(functions.ranked(), ", "))
		}
		if loop || steady {
			if len(v.Posing) > 0 {
				v.reason("Used a browser label (%s) with no recorded Referer. Browser privacy settings can also cause this.", v.Posing[0])
			}
			if len(families) >= 2 {
				v.reason("Switched between %d automated tools from one address: %s", len(families), strings.Join(families, ", "))
			}
			if probePath != "" {
				v.reason("Requested an unusual path (%s) consistent with checking the site's default response", probePath)
			}
		}
	case expanded && !v.coarseTime && oneRun && len(events) >= 200:
		if side := sideBySide(v, groups); side != nil {
			v.Verdict, v.Confidence = Possible, "low"
			samples = side
		}
	}
	v.addMarkers(markers)
	if v.Verdict == Agent && !v.coarseTime {
		v.addProbes(start, events)
		start = nil
	} else if v.Verdict == "" && v.Level == frameworks.Confirmed {
		v.Verdict = Label
	}
	if !expanded {
		return v, nil
	}
	if v.Verdict == Agent || v.Verdict == Possible {
		v.Exposure = exposure(events)
	}
	if v.Verdict != "" || len(v.Hints) > 0 {
		v.Examples = examples(samples)
		v.Variation.Endpoint = safe.Redact(v.Variation.Endpoint)
	}
	return v, start
}

func clients(v *Visit, events []event) (map[string][]*event, []string) {
	groups := map[string][]*event{}
	var names counts
	var tools []time.Time
	for i := range events {
		r := &events[i]
		ua := r.Client()
		groups[ua] = append(groups[ua], r)
		names.add(r.reportAgent())
		if r.client.Kind == "attack-tool" {
			r.tool = true
			tools = append(tools, r.Time)
		}
	}
	v.Clients, v.ClientOrder = names.values, names.ranked()
	var families []string
	automated := len(events)
	for _, g := range groups {
		ref := 0
		for _, r := range g {
			if r.HasReferer() {
				ref++
			}
		}
		c := g[0].client
		posing := c.Kind == "browser" && len(g) >= 3 && ref == 0
		if posing {
			v.Posing = append(v.Posing, g[0].reportAgent())
		}
		if c.Kind == "browser" && !posing || c.Kind == "headless" && 2*ref >= len(g) {
			for _, r := range g {
				r.browsing = true
			}
			automated -= len(g)
		}
		if c.Kind != "browser" && c.Kind != "empty" {
			families = append(families, c.Family)
		}
		if c.Kind == "empty" && !v.coarseTime {
			// Unnamed requests in the same burst count toward the known tool.
			j := 0
			for _, r := range g {
				for j < len(tools) && r.Time.Sub(tools[j]) > burstGap {
					j++
				}
				r.tool = j < len(tools) && tools[j].Sub(r.Time) <= burstGap
			}
		}
	}
	slices.Sort(v.Posing)
	v.AutomatedShare = float64(automated) / float64(len(events))
	families = uniqueSorted(families)
	for i, s := range families {
		families[i] = safe.Redact(FamilyName(s))
	}
	return groups, families
}

func attackKinds(events []*event) counts {
	var kinds counts
	for _, r := range events {
		for _, k := range r.kinds {
			kinds.add(k)
		}
	}
	return kinds
}

func examples(attacks []*event) []Example {
	var out []Example
	used := map[*event]bool{}
	for _, kind := range attackKinds(attacks).ranked() {
		for _, r := range attacks {
			if !used[r] && slices.Contains(r.kinds, kind) {
				used[r] = true
				out = append(out, example(r))
				break
			}
		}
		if len(out) == 3 {
			break
		}
	}
	return out
}

func (v *Visit) reason(format string, args ...any) {
	v.Reasons = append(v.Reasons, fmt.Sprintf(format, args...))
}

func (v *Visit) explainTiming() {
	t := v.Timing
	if t.Loop {
		v.reason("Recorded %s steps. %.0f%% contained multiple requests. %.0f%% of the gaps lasted 2 s to 3 min (median %s).", safe.Count(t.Bursts), 100*t.Multi, 100*t.ThinkShare, seconds(t.Median))
	} else {
		v.reason("Recorded %s steps. %.0f%% contained a single request. %.0f%% of the gaps lasted 2 s to 3 min (median %s).", safe.Count(t.Bursts), 100*(1-t.Multi), 100*t.ThinkShare, seconds(t.Median))
	}
}

func describeKinds(kinds counts) string {
	names := kinds.ranked()
	for i, k := range names {
		names[i] = kindNames[k]
	}
	return strings.Join(names, ", ")
}

func (v *Visit) explainAttacks(n int, kinds counts, tools []string, toolCount int) {
	ran := ""
	if len(tools) > 0 {
		ran = fmt.Sprintf(" (%s of them from %s, which it ran)", safe.Count(toolCount), strings.Join(tools, " and "))
	}
	v.reason("Sent %s matching requests of %d kinds%s: %s", safe.Count(n), len(kinds.keys), ran, describeKinds(kinds))
}
