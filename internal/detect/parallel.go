package detect

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/lucidbit/argus-scan/internal/safe"
)

// A scanner accompanied by another automated client is only a lead.
// The second client must have variations of its own during the scan.
func sideBySide(v *Visit, groups map[string][]*event) []*event {
	var scanners, clients []string
	for name, g := range groups {
		if len(g) >= 200 {
			scanners = append(scanners, name)
		}
		if g[0].client.Kind != "attack-tool" && !(g[0].client.Kind == "browser" && g[0].browsing) {
			clients = append(clients, name)
		}
	}
	slices.Sort(clients)
	slices.SortFunc(scanners, func(a, b string) int {
		if len(groups[a]) != len(groups[b]) {
			return len(groups[b]) - len(groups[a])
		}
		return strings.Compare(a, b)
	})
	for _, name := range scanners {
		scan := groups[name]
		start, end := scan[0].Time, scan[len(scan)-1].Time
		missing := 0
		for _, r := range scan {
			if r.Status == 404 {
				missing++
			}
		}
		if missing*5 < len(scan)*4 {
			continue
		}
		for _, ua := range clients {
			if ua == name {
				continue
			}
			var side, attacks []*event
			for _, r := range groups[ua] {
				if r.Time.Before(start) || r.Time.After(end) {
					continue
				}
				side = append(side, r)
				if len(r.kinds) > 0 {
					// Count request markers alone, excluding visit-wide account abuse.
					hit := *r
					if r.abuse {
						hit.kinds = hit.kinds[:len(hit.kinds)-1]
					}
					if len(hit.kinds) > 0 {
						attacks = append(attacks, &hit)
					}
				}
			}
			if len(attacks) < 3 {
				continue
			}
			kinds := attackKinds(attacks)
			variation := variations(attacks)
			t, pauses := rhythm(side)
			if len(kinds.keys) < 2 || variation.Requests < 5 || t.Bursts < 2 || t.ThinkShare < .6 {
				continue
			}
			apart := "a median " + seconds(t.Median)
			if len(pauses) <= 2 {
				parts := make([]string, len(pauses))
				for j, s := range pauses {
					parts[j] = seconds(s)
				}
				apart = strings.Join(parts, " and ")
			}
			v.reason("Ran a scanner: %s requests from %s in %s, %d%% of them for pages that do not exist", safe.Count(len(scan)), scan[0].reportAgent(), seconds(end.Sub(start).Seconds()), 100*missing/len(scan))
			v.reason("While the scanner ran, a second tool (%s) sent %d matching requests of %d kinds (%s) in %d steps, %s apart, %d of them different requests to %s", groups[ua][0].reportAgent(), len(attacks), len(kinds.keys), describeKinds(kinds), t.Bursts, apart, variation.Requests, safe.Redact(variation.Endpoint))
			if found := revisited(scan, side); len(found) > 0 {
				what := "a page"
				if len(found) > 1 {
					what = fmt.Sprintf("%d pages", len(found))
				}
				v.reason("The second tool asked for %s that the scanner had just found (%s)", what, strings.Join(found[:min(3, len(found))], ", "))
			}
			return attacks
		}
	}
	return nil
}

func revisited(scan, side []*event) []string {
	paths := map[string]time.Time{}
	for _, r := range scan {
		switch r.Status {
		case 200, 204, 301, 302, 307, 401, 403:
			if _, ok := paths[r.Path]; !ok && r.Path != "/" && r.Path != "/favicon.ico" && r.Path != "/robots.txt" {
				paths[r.Path] = r.Time
			}
		}
	}
	var found []string
	for _, r := range side {
		if t, ok := paths[r.Path]; ok && r.Time.After(t) {
			found = append(found, safe.Redact(r.Path))
			delete(paths, r.Path)
		}
	}
	return found
}
