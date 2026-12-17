package triage

import "slices"

// A qualifying span with n distinct IDs can have at most n/4 holes.
// Even using every ID retained for this route, a larger gap can never
// belong to one sequence. Split there before testing rolling windows so
// an unrelated object between two requests cannot hide a dense run.
// Keep the original chronological order inside each range.
func numericRanges(rows []candidate) [][]candidate {
	if len(rows) < 12 {
		return nil
	}
	numbers := make([]uint64, len(rows))
	for i := range rows {
		numbers[i] = rows[i].number
	}
	slices.Sort(numbers)
	numbers = slices.Compact(numbers)
	if len(numbers) < 12 {
		return nil
	}
	boundaries := []uint64{}
	for i := 1; i < len(numbers); i++ {
		if numbers[i]-numbers[i-1]-1 > uint64(len(numbers)/4) {
			boundaries = append(boundaries, numbers[i-1])
		}
	}
	if len(boundaries) == 0 {
		return [][]candidate{rows}
	}
	ranges := make([][]candidate, len(boundaries)+1)
	for i := range rows {
		bucket, _ := slices.BinarySearch(boundaries, rows[i].number)
		ranges[bucket] = append(ranges[bucket], rows[i])
	}
	return ranges
}

// Density and the interleaving ratio can fall when more traffic arrives.
// Try every possible start, selecting the longest qualifying prefix for it.
// A key has at most 1,024 rows. Reuse linear scratch space and spend at
// most quadratic time per key, even on a busy route with no matches.
type distributedSearch struct {
	peer, rank  []int
	numbers     []uint64
	frequencies []int
	peers       []peerState
	links       []neighbors
}

type peerState struct{ count, first int }
type neighbors struct{ prev, next int }

func newDistributedSearch(rows []candidate) *distributedSearch {
	index := make(map[string]int)
	n := len(rows)
	d := &distributedSearch{peer: make([]int, n), rank: make([]int, n), numbers: make([]uint64, n), links: make([]neighbors, n)}
	for i, r := range rows {
		ip := r.record.IP
		if _, ok := index[ip]; !ok {
			index[ip] = len(index)
		}
		d.peer[i] = index[ip]
		d.numbers[i] = r.number
	}
	d.peers = make([]peerState, len(index))
	slices.Sort(d.numbers)
	d.numbers = slices.Compact(d.numbers)
	d.frequencies = make([]int, len(d.numbers))
	for i, r := range rows {
		d.rank[i], _ = slices.BinarySearch(d.numbers, r.number)
	}
	return d
}

type distribution struct {
	distinct, changes int
}

// longest shrinks [start,end) from the right. Single-observation peers
// do not contribute. When a peer drops from two samples to one, unlink
// its remaining sample too, reconnecting its former neighbors.
func (d *distributedSearch) longest(kind string, start, end int) (int, distribution) {
	var counts distribution
	if end-start < 12 || len(d.peers) < 3 {
		return start, counts
	}
	clear(d.peers)
	clear(d.frequencies)
	eligible, requests := 0, 0
	for i := start; i < end; i++ {
		p := &d.peers[d.peer[i]]
		p.count++
		switch p.count {
		case 1:
			p.first = i
		case 2:
			eligible++
		}
	}
	if eligible < 3 {
		return start, counts
	}
	changes := func(i, j int) int {
		if i >= 0 && j >= 0 && d.peer[i] != d.peer[j] {
			return 1
		}
		return 0
	}
	last := -1
	for i := start; i < end; i++ {
		if d.peers[d.peer[i]].count < 2 {
			continue
		}
		requests++
		d.links[i] = neighbors{last, -1}
		if last >= 0 {
			d.links[last].next = i
			counts.changes += changes(last, i)
		}
		last = i
		rank := d.rank[i]
		d.frequencies[rank]++
		if d.frequencies[rank] == 1 {
			counts.distinct++
		}
	}
	remove := func(i int) {
		requests--
		left, right := d.links[i].prev, d.links[i].next
		counts.changes += changes(left, right) - changes(left, i) - changes(i, right)
		if left >= 0 {
			d.links[left].next = right
		}
		if right >= 0 {
			d.links[right].prev = left
		}
		rank := d.rank[i]
		d.frequencies[rank]--
		if d.frequencies[rank] == 0 {
			counts.distinct--
		}
	}
	lo, hi := 0, len(d.numbers)-1
	for eligible >= 3 && requests >= 12 {
		if kind == "DISTRIBUTED-AUTH" {
			if 2*counts.changes >= requests {
				return end, counts
			}
		} else {
			if counts.distinct < 12 {
				break
			}
			// Each boundary moves in only one direction as the window shrinks.
			for d.frequencies[lo] == 0 {
				lo++
			}
			for d.frequencies[hi] == 0 {
				hi--
			}
			if d.numbers[hi]-d.numbers[lo]+1 <= uint64(counts.distinct)*5/4 && 2*counts.changes >= counts.distinct {
				return end, counts
			}
		}
		end--
		p := &d.peers[d.peer[end]]
		if p.count >= 2 {
			remove(end)
			if p.count == 2 {
				remove(p.first)
				eligible--
			}
		}
		p.count--
	}
	return start, distribution{}
}
