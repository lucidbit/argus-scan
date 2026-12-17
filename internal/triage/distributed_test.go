package triage

import (
	"math/rand"
	"testing"
)

// Compare every candidate prefix against a slow re-count. This deliberately
// does not share the shrinking window's links, counts or ID ranking.
func recount(kind string, rows []candidate) (distribution, bool) {
	peers := map[string]int{}
	for _, r := range rows {
		peers[r.record.IP]++
	}
	n := 0
	for _, count := range peers {
		if count >= 2 {
			n++
		}
	}
	if n < 3 {
		return distribution{}, false
	}
	ids := map[uint64]bool{}
	last := ""
	var lo, hi uint64
	total, changes := 0, 0
	for _, r := range rows {
		ip := r.record.IP
		if peers[ip] < 2 {
			continue
		}
		if last != "" && last != ip {
			changes++
		}
		last = ip
		if total == 0 || r.number < lo {
			lo = r.number
		}
		hi = max(hi, r.number)
		ids[r.number] = true
		total++
	}
	d := distribution{len(ids), changes}
	if kind == "DISTRIBUTED-AUTH" {
		return d, total >= 12 && changes >= (total+1)/2
	}
	return d, len(ids) >= 12 && (hi-lo+1)*4 <= uint64(len(ids))*5 && changes >= (len(ids)+1)/2
}

func TestDistributedWindowReference(t *testing.T) {
	rng := rand.New(rand.NewSource(194))
	for trial := 0; trial < 120; trial++ {
		rows := make([]candidate, 12+rng.Intn(24))
		peers := 3 + rng.Intn(8)
		for i := range rows {
			r := &rows[i]
			r.record.IP = string(rune('a' + rng.Intn(peers)))
			r.number = uint64(i)
			switch rng.Intn(14) {
			case 0:
				r.number = 5000
			case 1:
				r.number = 0
			}
			if i > 0 && rng.Intn(4) == 0 {
				r.record.IP = rows[i-1].record.IP
			}
		}
		d := newDistributedSearch(rows)
		for _, kind := range []string{"DISTRIBUTED-AUTH", "DISTRIBUTED-ENUM"} {
			for start := 0; start < len(rows); start++ {
				end := min(len(rows), start+12+rng.Intn(20))
				want := start
				var facts distribution
				for j := start + 12; j <= end; j++ {
					if c, ok := recount(kind, rows[start:j]); ok {
						want, facts = j, c
					}
				}
				stop, got := d.longest(kind, start, end)
				if stop != want || stop != start && got != facts {
					t.Fatalf("%s trial %d [%d,%d) got %d %+v, want %d %+v", kind, trial, start, end, stop, got, want, facts)
				}
			}
		}
	}
}
