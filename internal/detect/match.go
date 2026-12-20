package detect

import (
	"regexp"
	"slices"
	"strings"

	"github.com/lucidbit/argus-scan/internal/exploits"
	"github.com/lucidbit/argus-scan/internal/frameworks"
	"github.com/lucidbit/argus-scan/internal/prefilter"
	"github.com/lucidbit/argus-scan/internal/safe"
)

type Client struct{ Family, Kind string }

func Classify(agent string) Client {
	s := strings.TrimSpace(agent)
	if s == "" || s == "-" {
		return Client{"empty", "empty"}
	}
	for _, r := range clientRules {
		if r.pattern.MatchString(s) {
			return Client{r.family, r.kind}
		}
	}
	if m := program.FindStringSubmatch(s); m != nil {
		return Client{strings.ToLower(m[1]), "other"}
	}
	return Client{"other", "other"}
}

func FamilyName(family string) string {
	switch family {
	case "bare-mozilla":
		return "bare Mozilla/5.0"
	case "empty":
		return "no User-Agent"
	}
	return family
}

// queryPairs preserves duplicates, empty values and the original order.
func queryPairs(q string, visit func(k, v string)) {
	for q != "" {
		var pair string
		pair, q, _ = strings.Cut(q, "&")
		if pair == "" {
			continue
		}
		k, v, _ := strings.Cut(pair, "=")
		visit(safe.Decode(k, true), safe.Decode(v, true))
	}
}

func decoded(s string, plus bool) string {
	for i := 0; i < 2; i++ {
		next := safe.Decode(s, plus)
		if next == s {
			break
		}
		s = next
	}
	return s
}

func payload(r *Request) string {
	path := decoded(r.Path, false)
	if r.Query == "" {
		return path
	}
	var b strings.Builder
	b.WriteString(path)
	queryPairs(r.Query, func(k, v string) {
		b.WriteByte('\n')
		b.WriteString(decoded(k, true))
		b.WriteByte('=')
		b.WriteString(decoded(v, true))
	})
	if b.Len() == len(path) {
		b.WriteByte('\n')
		b.WriteString(decoded(r.Query, true))
	}
	return b.String()
}

func accountFunction(path string) string {
	m := accountPath.FindStringSubmatch(path)
	for i := 1; i < len(m); i++ {
		if m[i] != "" {
			return accountFunctions[accountPath.SubexpNames()[i]]
		}
	}
	return ""
}

func accountRequest(r *Request) bool {
	status := r.ResponseStatus()
	return (r.Method == "POST" || r.Method == "PUT" || r.Method == "PATCH") && status >= 200 && status != 404 && status != 405 && status != 501
}

type matches struct {
	kinds []string
	signs []*frameworks.Sign
}

type agentMatches struct {
	matches
	client Client
	artex  *frameworks.ARTEXMarker
}

type Engine struct {
	catalog  frameworks.Catalog
	exploits *exploits.Catalog
	agents   map[string]agentMatches
	targets  map[string]matches
	headers  map[string][]string
}

func New(c frameworks.Catalog) *Engine {
	return &Engine{catalog: c, agents: map[string]agentMatches{}, targets: map[string]matches{}, headers: map[string][]string{}}
}

// WithExploits names known exploits in requests. An exploit-level hit also
// counts as a request match of the existing "exploit" kind.
func (e *Engine) WithExploits(c *exploits.Catalog) *Engine {
	e.exploits = c
	return e
}

// Very long fields bypass caches. Each cache has a fixed entry ceiling.
func remember[T any](m map[string]T, key string, v T) {
	if len(key) > 512 {
		return
	}
	if len(m) >= 8192 {
		clear(m)
	}
	m[strings.Clone(key)] = v
}

func (e *Engine) agent(s string) agentMatches {
	if result, ok := e.agents[s]; ok {
		return result
	}
	result := agentMatches{client: Classify(s)}
	result.signs = e.catalog.Match(s, false)
	// Normalize padding only for the default marker. The original catalog
	// matches also feed independent behavior checks and the optional review.
	agent, signs := strings.TrimSpace(s), result.signs
	if agent != s {
		signs = e.catalog.Match(agent, false)
	}
	result.artex = frameworks.ARTEXUserAgent(agent, signs)
	remember(e.agents, s, result)
	return result
}

func addKind(kinds []string, kind string) []string {
	if slices.Contains(kinds, kind) {
		return kinds
	}
	return append(kinds, kind)
}

var targetFilters = func() []prefilter.Filter {
	f := make([]prefilter.Filter, len(attackRules))
	for i, r := range attackRules {
		f[i] = prefilter.New(r.pattern)
	}
	return f
}()

func (e *Engine) matchTarget(r *Request) matches {
	uri := r.URI()
	if m, ok := e.targets[uri]; ok {
		return m
	}
	m := matches{signs: e.catalog.Match(uri, true)}
	text := payload(r)
	path, raw, decodedText := prefilter.Fold(r.Path), prefilter.Fold(uri), prefilter.Fold(text)
	for i, rule := range attackRules {
		var s, folded string
		switch rule.field {
		case "headers":
			continue
		case "path":
			s, folded = r.Path, path
		case "raw":
			s, folded = uri, raw
		default:
			s, folded = text, decodedText
		}
		if targetFilters[i].Possible(folded) && rule.pattern.MatchString(s) {
			m.kinds = addKind(m.kinds, rule.kind)
		}
	}
	remember(e.targets, uri, m)
	return m
}

// matchExploits reads the method and client headers as well as the target,
// so its result is not cached by target. The catalog's literal index keeps
// requests that cannot match to one pass over their text.
func (e *Engine) matchExploits(r *Request) []exploits.Hit {
	return e.exploits.Match(exploits.Request{Method: r.Method, Path: r.Path, Query: r.Query, Agent: r.Agent, Referer: r.Referer})
}

func (e *Engine) matchHeaders(r *Request) []string {
	s := r.Agent + "\n" + r.Referer
	if kinds, ok := e.headers[s]; ok {
		return kinds
	}
	var kinds []string
	for _, rule := range attackRules {
		if rule.field == "headers" && rule.pattern.MatchString(s) {
			kinds = addKind(kinds, rule.kind)
		}
	}
	remember(e.headers, s, kinds)
	return kinds
}

// event annotations are local to the visit. Never mutate a cached slice
// when adding header matches or the visit-level account abuse decision.
type event struct {
	*Request
	client                        Client
	kinds                         []string
	exploits                      []exploits.Hit
	artex                         *frameworks.ARTEXMarker
	function                      string
	tool, browsing, abuse, marker bool
}

func (r *event) own() bool { return !r.tool && !r.browsing }

type marker struct {
	*frameworks.Sign
	examples []Example
	count    int
}

func (e *Engine) annotate(reqs []Request, collectExamples bool) ([]event, []*marker) {
	events := make([]event, len(reqs))
	var markers []*marker
	bySign := map[*frameworks.Sign]*marker{}
	for i := range reqs {
		r := &reqs[i]
		a := e.agent(r.Client())
		m := e.matchTarget(r)
		ev := &events[i]
		*ev = event{Request: r, client: a.client, artex: a.artex, kinds: m.kinds[:len(m.kinds):len(m.kinds)], exploits: e.matchExploits(r)}
		for _, h := range ev.exploits {
			if h.Level == exploits.Exploit {
				ev.kinds = addKind(ev.kinds, "exploit")
			}
		}
		for _, kind := range e.matchHeaders(r) {
			ev.kinds = addKind(ev.kinds, kind)
		}
		if accountRequest(r) {
			ev.function = accountFunction(r.Path)
		}
		ev.marker = len(a.signs)+len(m.signs) > 0
		if !collectExamples || !ev.marker {
			continue
		}
		for _, group := range [][]*frameworks.Sign{a.signs, m.signs} {
			for _, sign := range group {
				if sign.URL && slices.ContainsFunc(a.signs, func(s *frameworks.Sign) bool { return s.Name == sign.Name }) {
					continue
				}
				hit := bySign[sign]
				if hit == nil {
					hit = &marker{Sign: sign}
					bySign[sign] = hit
					markers = append(markers, hit)
				}
				hit.count++
				if hit.count <= 3 {
					hit.examples = append(hit.examples, example(ev))
				}
			}
		}
	}
	return events, markers
}

var numericSegment = regexp.MustCompile(`^\d+$`)

func endpoint(path string) string {
	if !strings.ContainsAny(path, "0123456789") {
		return path
	}
	parts := strings.Split(path, "/")
	for i := 1; i < len(parts); i++ {
		if numericSegment.MatchString(parts[i]) {
			parts[i] = "{n}"
		}
	}
	return strings.Join(parts, "/")
}

func variations(attacks []*event) Variation {
	var top Variation
	seen := map[string]map[string]bool{}
	for _, r := range attacks {
		path := endpoint(r.Path)
		if seen[path] == nil {
			seen[path] = map[string]bool{}
		}
		seen[path][r.URI()] = true
		if n := len(seen[path]); n > top.Requests || n == top.Requests && path > top.Endpoint {
			top = Variation{path, n}
		}
	}
	return top
}
