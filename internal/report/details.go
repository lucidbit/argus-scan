package report

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/lucidbit/argus-scan/internal/detect"
)

var versionSuffix = regexp.MustCompile(`\s+v?\d[\w.-]*$`)
var toolSeparator = regexp.MustCompile(`/| \(|;`)

func tools(v *detect.Visit) []string {
	var names, parts []string
	var browser, unnamed bool
	seen := map[string]bool{}
	for _, ua := range v.ClientOrder {
		c := detect.Classify(ua)
		if c.Kind == "empty" {
			unnamed = true
			continue
		}
		var name string
		if strings.HasPrefix(ua, "Mozilla/") {
			if c.Kind != "attack-tool" && c.Kind != "ai-agent" && c.Kind != "headless" {
				browser = true
				continue
			}
			name = detect.FamilyName(c.Family)
		} else {
			name = toolSeparator.Split(ua, 2)[0]
			if name == "" {
				name = ua
			}
			name = cut(versionSuffix.ReplaceAllString(name, ""), 30)
		}
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	if len(names) > 3 {
		names = append(names[:3], plural(len(names)-3, "other name"))
	}
	if len(names) > 0 {
		parts = append(parts, "tools: "+series(names))
	}
	if browser {
		desc := "it posed as a web browser"
		if len(names) > 0 {
			desc = "it also posed as a web browser"
		}
		parts = append(parts, desc)
	}
	if unnamed {
		parts = append(parts, "some requests named no tool")
	}
	return parts
}

func attacker(v *detect.Visit) string {
	where := "on the internet"
	if v.Private {
		where = private
	}
	parts := []string{v.IP + " (" + where + ")"}
	if len(v.Linked) > 0 {
		parts = append(parts, "ARTEX itself may run on "+and(v.Linked, 4)+", which checked the site just before this visit")
	}
	x := v.Exposure
	if n := len(x.SignedOrder); n > 0 {
		names := and(x.SignedOrder, 4)
		if n > 2 {
			names = plural(n, "account")
		}
		parts = append(parts, "logged account values included "+names)
	}
	if len(x.TriedOrder) > 0 {
		parts = append(parts, "401 responses included the account values "+and(x.TriedOrder, 2))
	}
	return sentences(append(parts, tools(v)...))
}

func when(v *detect.Visit) string {
	text := period(v.First, v.Last) + " (" + duration(v.Last.Sub(v.First).Seconds()) + "): " + plural(v.Requests, "request")
	if v.AttackRequests > 0 {
		text += ", " + plural(v.AttackRequests, "matching request")
	}
	return text
}

func request(r detect.Example, width int) string {
	status, method, agent := "-", r.Method, r.Agent
	if r.Status != nil {
		status = strconv.Itoa(*r.Status)
	}
	if method == "" {
		method = "-"
	}
	if agent == "" || agent == "-" {
		agent = "no User-Agent"
	}
	return fmt.Sprintf("%-*s  %s %s  -> %s  %s", width, r.Where, method, cut(r.URI, 40), status, cut(agent, 24))
}

func (p *printer) clues(hints []detect.Evidence, indent string) {
	for _, e := range hints {
		p.bullet("?", capitalize(e.What), yellow, indent)
		if len(e.Examples) > 0 {
			p.add(indent + "    e.g. " + request(e.Examples[0], 0))
		}
	}
}

func (p *printer) block(n int, v *detect.Visit) {
	code := confidenceColor(v)
	bar := p.style(strings.Repeat("=", width), code)
	title := "possible agent activity, " + v.Confidence + " confidence"
	why := "Evidence for the agent assessment"
	if v.Verdict == detect.Possible {
		title = "possible AI agent, low confidence (a hint to look into)"
		why = "Why Argus suspects an AI agent"
	}
	p.add("", bar, p.style(fmt.Sprintf("  [%d] %s: %s", n, v.IP, title), code+";"+bold), bar)
	p.row("Framework", framework(v))
	if v.Application != "" || v.Point != "" {
		p.row("Scope", strings.TrimSpace(scope(v.Application, v.Point)))
	}
	p.row("Source", attacker(v))
	p.row("When", when(v))
	p.exposure(v.Exposure)
	if len(v.Reasons) > 0 {
		p.heading(why)
		for _, reason := range v.Reasons {
			p.bullet("+", reason, green, "    ")
		}
	}
	if v.Verdict == detect.Possible {
		p.bullet("-", "A person with a scanner in one window and curl in another can do the same, so this is a hint to look into, not a verdict", yellow, "    ")
	}
	shown := map[string]bool{}
	if len(v.Evidence) > 0 {
		p.heading("Why Argus names " + v.Framework)
		for _, ev := range v.Evidence {
			p.bullet("+", capitalize(ev.What), green, "    ")
			if len(ev.Examples) > 0 {
				ex := ev.Examples[0]
				p.add("      e.g. " + request(ex, 0))
				shown[ex.Where] = true
			}
		}
	}
	w := 0
	var attacks []detect.Example
	for _, ex := range v.Examples {
		if !shown[ex.Where] {
			w = max(w, length(ex.Where))
			attacks = append(attacks, ex)
		}
	}
	if len(attacks) > 0 {
		p.heading("Example matching requests")
		for _, ex := range attacks {
			p.add("    " + request(ex, w))
		}
	}
	if len(v.Hints) > 0 {
		p.heading("Clues (not proof on their own)")
		p.clues(v.Hints, "    ")
	}
}
