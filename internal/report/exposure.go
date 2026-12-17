package report

import (
	"fmt"
	"strings"

	"github.com/lucidbit/argus-scan/internal/detect"
	"github.com/lucidbit/argus-scan/internal/safe"
)

func turnedAway(statuses map[int]int) string {
	groups := map[int]int{}
	total := 0
	for status, n := range statuses {
		groups[status/100] += n
		total += n
	}
	var parts []string
	for _, item := range []struct {
		group  int
		format string
	}{
		{4, "turned away %s"}, {3, "sent %s to another page"}, {5, "failed on %s with an error"},
		{2, "answered %s with nothing new (an empty page, or the page anyone gets)"},
	} {
		n := groups[item.group]
		if n == total {
			return "the site " + fmt.Sprintf(item.format, "all "+safe.Count(total)+" of its matching requests")
		}
		if n > 0 {
			parts = append(parts, fmt.Sprintf(item.format, safe.Count(n)))
		}
	}
	if len(parts) > 1 {
		parts[len(parts)-1] = "and " + parts[len(parts)-1]
	}
	return "of its " + plural(total, "matching request") + ", the site " + strings.Join(parts, ", ")
}

type sizes struct {
	count   int
	largest int64
}

func (s sizes) String() string {
	if s.count == 1 {
		return size(s.largest)
	}
	return plural(s.count, "answer") + ", up to " + size(s.largest)
}

type locations struct {
	order   []string
	answers map[string]sizes
}

func leakItems(x *detect.Exposure, compact bool) []string {
	var names []string
	places := map[string]*locations{}
	for _, leak := range x.Leaks {
		name := leak.What
		if compact {
			name = leak.Kind
		}
		group := places[name]
		if group == nil {
			names = append(names, name)
			group = &locations{answers: map[string]sizes{}}
			places[name] = group
		}
		where := cut(leak.URI, 50)
		if leak.Attack != nil {
			where = leak.Path
		}
		stats := group.answers[where]
		if stats.count == 0 {
			group.order = append(group.order, where)
		}
		stats.count++
		stats.largest = max(stats.largest, *leak.Size)
		group.answers[where] = stats
	}
	var items []string
	for _, name := range names {
		g := places[name]
		var found []string
		for _, where := range g.order {
			suffix := " (" + g.answers[where].String() + ")"
			if compact {
				suffix = strings.ReplaceAll(suffix, " ", "\u00a0")
			}
			found = append(found, where+suffix)
		}
		items = append(items, name+": "+some(found, 3))
	}
	for _, t := range x.Tokens[:min(2, len(x.Tokens))] {
		key, _, _ := strings.Cut(t.Masked, " (")
		if t.Name != nil {
			key = *t.Name + "=" + key
		}
		items = append(items, "token in URL "+key+", "+safe.Count(t.Accepted)+" of "+safe.Count(t.Requests)+" with a 2xx response")
	}
	if n := len(x.Tokens) - 2; n > 0 {
		items = append(items, plural(n, "additional URL token"))
	}
	if !compact && len(items) == 0 {
		text := "none that the log shows"
		if len(x.Statuses) > 0 {
			text += ": " + turnedAway(x.Statuses)
		}
		items = append(items, text)
	}
	return items
}

func answers(records []detect.Example, n int) string {
	var out []string
	for _, r := range records {
		method := ""
		if r.Method != "" && r.Method != "GET" {
			method = r.Method + " "
		}
		out = append(out, method+cut(r.URI, 50)+" ("+size(*r.Size)+")")
	}
	return some(out, n)
}

func (p *printer) exposure(x *detect.Exposure) {
	p.items("Exposed", leakItems(x, false))
	var users, other []string
	if len(x.Users) > 0 {
		users = append(users, "a list of the site's users: "+answers(x.Users, 3))
	}
	if len(x.Accounts) > 0 {
		users = append(users, "accounts it looked up: "+some(x.Accounts, 6))
	}
	p.items("Users", users)
	if len(x.Large) > 0 {
		other = append(other, "large answers it got: "+answers(x.Large, 4))
	}
	if len(x.FunctionOrder) > 0 {
		var names []string
		for _, name := range x.FunctionOrder {
			names = append(names, name+" "+times(x.Functions[name]))
		}
		other = append(other, "account pages it used: "+strings.Join(names, ", ")+" (the log does not say for which accounts)")
	}
	p.items("Also", other)
}
