package report

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/lucidbit/argus-scan/internal/detect"
	"github.com/lucidbit/argus-scan/internal/frameworks"
	"github.com/lucidbit/argus-scan/internal/safe"
)

func among(k, total int) string {
	switch {
	case total == 1:
		return ""
	case k == total:
		return " in all " + plural(total, "visit")
	default:
		return " in " + safe.Count(k) + " of the " + plural(total, "visit")
	}
}

func frameworkSummary(attacks []*detect.Visit) string {
	if len(attacks) == 1 {
		return framework(attacks[0])
	}
	type frequency struct{ total, confirmed int }
	counts := map[string]frequency{}
	var names []string
	missing := 0
	for _, v := range attacks {
		if v.Framework == "" {
			missing++
			continue
		}
		n := counts[v.Framework]
		if n.total == 0 {
			names = append(names, v.Framework)
		}
		n.total++
		if v.Level == frameworks.Confirmed {
			n.confirmed++
		}
		counts[v.Framework] = n
	}
	if len(names) == 0 {
		return unknown
	}
	slices.SortStableFunc(names, func(a, b string) int { return counts[b].total - counts[a].total })
	var parts []string
	for _, name := range names {
		n := counts[name]
		how := "inferred"
		if n.confirmed == n.total {
			how = "self-identified"
		} else if n.confirmed > 0 {
			how = "self-identified in " + safe.Count(n.confirmed) + ", inferred in " + safe.Count(n.total-n.confirmed)
		}
		parts = append(parts, name+among(n.total, len(attacks))+" ("+how+")")
	}
	if missing > 0 {
		parts = append(parts, "unknown in the other "+safe.Count(missing))
	}
	return series(parts)
}

func attackerSummary(shown []*detect.Visit) string {
	ips := map[string]bool{}
	signed := map[string]bool{}
	var names, hosts []string
	local := 0
	for _, v := range shown {
		if !ips[v.IP] && v.Private {
			local++
		}
		ips[v.IP] = true
		if len(v.Exposure.SignedOrder) > 0 {
			signed[v.IP] = true
		}
		names = append(names, v.Exposure.SignedOrder...)
		hosts = append(hosts, v.Linked...)
	}
	n := len(ips)
	who := plural(n, "IP address")
	switch local {
	case n:
		who += ", " + private
	case 0:
		who += ", on the internet"
	default:
		who += ": " + safe.Count(n-local) + " on the internet, " + safe.Count(local) + " " + strings.Replace(private, ", ", " (", 1) + ")"
	}
	parts := []string{who}
	if k := len(signed); k > 0 {
		them := safe.Count(k) + " of them"
		if k == n {
			switch k {
			case 1:
				them = "it"
			case 2:
				them = "both"
			default:
				them = "all of them"
			}
		}
		slices.Sort(names)
		parts = append(parts, them+" had records with the account field "+and(slices.Compact(names), 3))
	}
	if len(hosts) > 0 {
		slices.Sort(hosts)
		parts = append(parts, "ARTEX itself may run on "+and(slices.Compact(hosts), 3))
	}
	return sentences(parts)
}

func (p *printer) answers(shown []*detect.Visit, agents int) {
	possible := len(shown) - agents
	if agents == 0 {
		found := "no visit met the agent threshold"
		if possible > 0 {
			found += ", but " + plural(possible, "possible AI agent") + " (low confidence, a hint to look into)"
		}
		p.row("Agent", found)
		return
	}
	attacks := shown[:agents]
	first, last := attacks[0].First, attacks[0].Last
	for _, v := range attacks {
		if v.First.Before(first) {
			first = v.First
		}
		if v.Last.After(last) {
			last = v.Last
		}
	}
	desc := plural(agents, "visit") + " consistent with agent activity"
	if agents == 1 {
		desc = "1 visit consistent with agent activity"
	}
	found := desc + ", " + period(first, last)
	if possible > 0 {
		found += ", plus " + plural(possible, "possible AI agent") + " (low confidence)"
	}
	p.row("Agent", found)
	p.row("Framework", frameworkSummary(attacks))
	exposed, lists := 0, 0
	var names []string
	seen := map[string]bool{}
	for _, v := range shown {
		if v.Exposure.Found {
			exposed++
		}
		if len(v.Exposure.Users) > 0 {
			lists++
		}
		for _, name := range v.Exposure.Accounts {
			if !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
		}
	}
	if exposed > 0 {
		p.row("Review", "possible exposure"+among(exposed, len(shown))+", listed below")
	} else {
		p.row("Review", "no response met the exposure criteria")
	}
	var users []string
	if lists > 0 {
		users = append(users, "user-list routes returned responses"+among(lists, len(shown)))
	}
	if len(names) > 0 {
		if len(names) > 4 {
			names = append(names[:4], safe.Count(len(names)-4)+" more")
		}
		desc := "accounts looked up: "
		if lists > 0 {
			desc = "the accounts looked up were "
			if len(names) == 1 {
				desc = "the account looked up was "
			}
		}
		users = append(users, desc+series(names))
	}
	if len(users) > 0 {
		p.row("Users", strings.Join(users, ", and "))
	}
	p.row("Sources", attackerSummary(shown))
}

// Preserve the scan's confidence, request count and IP ordering within
// each group. The text report brings likely exposures to the top.
func priority(a, b *detect.Visit) int {
	ax, bx := a.Exposure, b.Exposure
	prefer := func(first, second bool) int {
		if first == second {
			return 0
		}
		if first {
			return -1
		}
		return 1
	}
	for _, d := range []int{
		prefer(a.Verdict == detect.Agent, b.Verdict == detect.Agent),
		prefer(ax.Found, bx.Found),
		prefer(a.Confidence == "high", b.Confidence == "high"),
		len(bx.Kinds) - len(ax.Kinds),
		prefer(len(ax.Users)+len(ax.Accounts) > 0, len(bx.Users)+len(bx.Accounts) > 0),
	} {
		if d != 0 {
			return d
		}
	}
	return 0
}

func (p *printer) overview(shown []*detect.Visit) {
	oneDay := true
	date := shown[0].First.Format(time.DateOnly)
	for _, v := range shown {
		if v.First.Format(time.DateOnly) != date || v.Last.Format(time.DateOnly) != date {
			oneDay = false
			break
		}
	}
	type row [6]string
	rows := []row{{"#", "IP", "Confidence", "Framework", "Time (UTC)", "Review"}}
	leaks := make([][]string, len(shown))
	hasLeaks := false
	for i, v := range shown {
		leaks[i] = leakItems(v.Exposure, true)
		exposed := "none"
		if n := len(leaks[i]); n > 0 {
			exposed = plural(n, "lead")
			hasLeaks = true
		}
		rows = append(rows, row{fmt.Sprint(i + 1), cut(v.IP, 64), v.Confidence, level(v), span(v.First, v.Last, oneDay), exposed})
	}
	var widths [6]int
	for _, r := range rows {
		for j, cell := range r {
			widths[j] = max(widths[j], length(cell))
		}
	}
	p.add("")
	for i, r := range rows {
		var line strings.Builder
		for j, cell := range r {
			code := ""
			switch {
			case i == 0:
				code = bold
			case j == 2:
				code = confidenceColor(shown[i-1])
			case j == 5 && cell != "none":
				code = red
			}
			line.WriteString("  ")
			pad := spaces(widths[j] - length(cell))
			if j == 0 {
				line.WriteString(pad)
			}
			line.WriteString(p.style(cell, code))
			if j > 0 && j < len(r)-1 {
				line.WriteString(pad)
			}
		}
		p.add(line.String())
	}
	if !hasLeaks {
		return
	}
	p.heading("Response and URL leads to verify")
	lead := 6 + widths[0] + widths[1]
	for i, items := range leaks {
		prefix := fmt.Sprintf("  %*d  %-*s  ", widths[0], i+1, widths[1], rows[i+1][1])
		for _, item := range items {
			for _, line := range wrap(item, "", "  ", max(40, width-lead), false) {
				p.add(prefix + strings.ReplaceAll(line, "\u00a0", " "))
				prefix = spaces(lead)
			}
		}
	}
}
