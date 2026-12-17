package detect

import (
	"fmt"
	"math"
	"slices"
	"time"
)

const burstGap = 2 * time.Second
const minSpread = .25

type Timing struct {
	Bursts                            int
	ThinkShare, Median, Spread, Multi float64
	Loop                              bool
}

func seconds(s float64) string {
	if s < 120 {
		return fmt.Sprintf("%.0f s", s)
	}
	return fmt.Sprintf("%.0f min", s/60)
}

// rhythm groups adjacent requests into bursts. The population coefficient
// of variation distinguishes irregular pauses from a fixed-rate schedule.
func rhythm(events []*event) (Timing, []float64) {
	if len(events) == 0 {
		return Timing{}, nil
	}
	var pauses []float64
	var sum float64
	multi, think, run := 0, 0, 1
	for i := 1; i < len(events); i++ {
		gap := events[i].Time.Sub(events[i-1].Time)
		if gap <= burstGap {
			run++
			continue
		}
		if run >= 2 {
			multi++
		}
		run = 1
		pauses = append(pauses, gap.Seconds())
		sum += gap.Seconds()
		if gap <= 180*time.Second {
			think++
		}
	}
	if run >= 2 {
		multi++
	}
	n := len(pauses)
	t := Timing{Bursts: n + 1, Multi: float64(multi) / float64(n+1)}
	if n == 0 {
		return t, nil
	}
	t.ThinkShare = float64(think) / float64(n)
	mean := sum / float64(n)
	var variance float64
	for _, s := range pauses {
		variance += (s - mean) * (s - mean)
	}
	t.Spread = math.Sqrt(variance/float64(n)) / mean
	ordered := slices.Clone(pauses)
	slices.Sort(ordered)
	t.Median = (ordered[(n-1)/2] + ordered[n/2]) / 2
	t.Loop = t.Bursts >= 4 && t.ThinkShare >= .6 && t.Median <= 90 && t.Spread >= minSpread && t.Multi >= .5
	return t, pauses
}
