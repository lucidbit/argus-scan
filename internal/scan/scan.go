// Package scan orders logs and reduces visits to reportable findings.
package scan

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/lucidbit/argus-scan/internal/detect"
	"github.com/lucidbit/argus-scan/internal/exploits"
	"github.com/lucidbit/argus-scan/internal/frameworks"
	"github.com/lucidbit/argus-scan/internal/hunt"
	"github.com/lucidbit/argus-scan/internal/logs"
	"github.com/lucidbit/argus-scan/internal/safe"
	"github.com/lucidbit/argus-scan/internal/triage"
)

type Options struct {
	Allow          *triage.Watch
	Selection      logs.Selection
	ExperimentalAI bool
	SeparateFiles  bool
	Top            int
	Triage         triage.Options
	OnRequest      triage.RequestObserver
	OnIncident     func(*triage.Incident) error
	// Watch follows addresses and networks. Timeline keeps every request
	// of the findings and watched addresses, up to TimelineRows.
	Watch        *Watch
	Timeline     bool
	TimelineRows int
}
type Result struct {
	Hunt                                                    *hunt.Review `json:"-"`
	Allowed                                                 []triage.Record
	Correlation                                             Correlation
	Selection                                               logs.Selection
	ExperimentalAI                                          bool
	SeparateFiles                                           bool
	Review                                                  triage.Report
	Top                                                     int
	Segments, Omitted                                       int
	Stats                                                   logs.Stats
	Addresses, Visits                                       int
	OtherAddresses, OtherVisits, OtherRequests, WithAttacks int
	Flagged, Hinted                                         []*detect.Visit
	Watch                                                   []WatchStat
	// Timeline is open until Close, when a report has written it.
	Timeline *Timeline
}

// Close releases the temporary timeline.
func (r *Result) Close() error {
	if r == nil {
		return nil
	}
	return r.Timeline.Close()
}

func Run(ctx context.Context, files []logs.Input, stdin io.Reader, progress logs.Progress) (*Result, error) {
	return WithOptions(ctx, files, stdin, progress, Options{})
}

func WithOptions(ctx context.Context, files []logs.Input, stdin io.Reader, progress logs.Progress, o Options) (*Result, error) {
	l := defaults
	if o.Selection.Memory > 0 {
		l.run = min(l.run, int(o.Selection.Memory/32))
		l.retained = min(l.retained, o.Selection.Memory/16)
	}
	return analyze(ctx, files, stdin, progress, l, o)
}

func runScan(ctx context.Context, files []logs.Input, stdin io.Reader, progress logs.Progress, limits limits) (result *Result, err error) {
	return analyze(ctx, files, stdin, progress, limits, Options{ExperimentalAI: true})
}

func analyze(ctx context.Context, files []logs.Input, stdin io.Reader, progress logs.Progress, limits limits, o Options) (result *Result, err error) {
	catalog, err := frameworks.Load()
	if err != nil {
		return nil, err
	}
	signatures, err := exploits.Load()
	if err != nil {
		return nil, err
	}
	engine := detect.New(catalog).WithExploits(signatures)
	s := sorter{limits: limits}
	defer func() {
		if cleanupErr := s.cleanup(); cleanupErr != nil {
			err = errors.Join(err, fmt.Errorf("removing temporary files: %w", cleanupErr))
		}
	}()
	if o.Triage.Config == nil {
		o.Triage.Config = triage.DefaultConfig()
	}
	cfg := o.Triage.Config
	visitGap := time.Duration(cfg.VisitGapMinutes) * time.Minute
	baseline := triage.NewBaseline()
	baseline.MaxPaths = cfg.MaxBaselinePaths
	joins := joinIndex{idLimit: cfg.MaxJoinIDs}
	allowed := []triage.Record{}
	var allowCount int
	o.Selection.SeparateFiles = o.SeparateFiles
	if o.Triage.Keyword != "" {
		o.Triage.Keyword = strings.ToLower(o.Triage.Keyword)
		o.Selection.KeywordSHA = fmt.Sprintf("%x", sha256.Sum256([]byte(o.Triage.Keyword)))
	}
	canJoin := !o.SeparateFiles && len(files) > 1
	watch := newWatchState(o.Watch)
	var timeline *Timeline
	if o.Timeline {
		n := o.TimelineRows
		if n <= 0 {
			n = DefaultTimelineRows
		}
		if timeline, err = newTimeline(n); err != nil {
			return nil, err
		}
		defer func() {
			if err != nil {
				timeline.Close()
			}
		}()
	}
	stats, err := logs.ReadSelected(ctx, files, stdin, progress, o.Selection, func(r logs.Request) error {
		if o.Allow.Contains(r.IP, r.Time) {
			allowCount++
			if len(allowed) < 100 {
				allowed = append(allowed, triage.Evidence(&r))
			}
			// A followed address stays followed when it is allowlisted:
			// its requests are counted and kept in the timeline, but make
			// no findings.
			if watch.observeAllowed(&r) && timeline != nil {
				return timeline.spool([]logs.Request{r})
			}
			return nil
		}
		if o.SeparateFiles && r.Host == "" {
			r.Host = r.File
			r.HostInferred = true
		}
		if canJoin {
			joins.observe(&r)
		}
		baseline.Observe(r)
		return s.add(r)
	})
	if err != nil {
		return nil, err
	}
	if timeline != nil && (timeline.pending > 0 || timeline.skipped > 0) {
		if err = timeline.keep(timelineVisit{watched: true, allowed: true}); err != nil {
			return nil, err
		}
	}
	if progress != nil {
		progress("Sorting", safe.Count(stats.Requests)+" requests by address and time")
	}
	stats.Allowed = allowCount
	stats.Requests -= allowCount
	links := joins.decide(&stats)
	out := &Result{Allowed: allowed, Correlation: links, Selection: o.Selection, ExperimentalAI: o.ExperimentalAI, Stats: stats, Top: o.Top, SeparateFiles: o.SeparateFiles}
	if out.Top == 0 {
		out.Top = 10
	}
	o.Triage.Stream = o.OnIncident != nil
	review := triage.New(baseline, o.Triage)
	var watched bool
	var probes []*detect.Probe
	var visit []logs.Request
	var ip, scope string
	var continued, visitFlagged bool
	var other, attacked bool
	var checked, used int
	retain := func(weight int64) bool {
		if weight > limits.retained {
			out.Omitted++
			return false
		}
		limits.retained -= weight
		return true
	}
	finish := func(more bool) error {
		if len(visit) == 0 {
			return nil
		}
		if progress != nil && (checked == 0 || checked/4096 != (checked+len(visit))/4096) {
			progress("Checking", fmt.Sprintf("%d%% of %s requests (%s visits from %s addresses)", int(float64(checked)*100/float64(stats.Requests)), safe.Count(stats.Requests), safe.Count(out.Visits), safe.Count(out.Addresses)))
		}
		v, p, observed := engine.Inspect(visit, o.ExperimentalAI)
		if err := review.Observe(visit, observed, o.OnRequest); err != nil {
			return err
		}
		v.Segment = continued || more
		// A busy visit's earlier segments are spooled before its result is
		// known and rewound if it ends without a finding.
		if timeline != nil && more {
			if err := timeline.spool(visit); err != nil {
				return err
			}
		}
		if !more {
			item := review.FinishAssessedVisit(v)
			if item != nil && o.OnIncident != nil {
				if err := o.OnIncident(item); err != nil {
					return err
				}
			}
			if watch != nil {
				watch.visit(ip, item != nil)
			}
			if timeline != nil {
				var err error
				if item != nil || watched {
					err = timeline.spool(visit)
				}
				switch {
				case err != nil:
				case item != nil:
					err = timeline.keep(timelineVisit{ip: item.IP, application: item.Application, point: item.Point, first: item.First, watched: watched})
				case watched:
					err = timeline.keep(timelineVisit{watched: true})
				default:
					err = timeline.drop()
				}
				if err != nil {
					return err
				}
			}
			watched = false
			out.Visits++
		} else {
			out.Segments++
		}
		continued = more
		if p != nil && !v.Segment && retain(p.Weight()) {
			probes = append(probes, p)
		}
		checked += len(visit)
		if o.ExperimentalAI && v.Verdict != "" {
			visitFlagged = true
			if retain(v.Weight()) {
				out.Flagged = append(out.Flagged, v)
			}
		} else {
			out.OtherRequests += v.Requests
			if !other {
				out.OtherAddresses++
				other = true
			}
			if v.AttackRequests > 0 {
				if !attacked {
					out.WithAttacks++
					attacked = true
				}
				if o.ExperimentalAI && len(v.Hints) > 0 && retain(v.Weight()) {
					out.Hinted = append(out.Hinted, v)
				}
			}
		}

		if !more {
			if !visitFlagged {
				out.OtherVisits++
			}
			visitFlagged = false
		}
		clear(visit)
		visit = visit[:0]
		if cap(visit) > 8192 {
			visit = nil
		}
		used = 0
		return nil
	}
	// Only the current address needs an input position. Assign it to
	// all its flagged visits once we have seen every record for that
	// address. Keeping a position for every IP would defeat disk sorting.
	var firstSeen, firstFlag int
	finishAddress := func() error {
		if err := finish(false); err != nil {
			return err
		}
		for _, v := range out.Flagged[firstFlag:] {
			v.AddressOrder = firstSeen
		}
		firstFlag = len(out.Flagged)
		return nil
	}
	err = relay(ctx, s.sorted, func(r logs.Request) error {
		if joins.skip[r.InputOrder] {
			return nil
		}
		joins.apply(&r)
		if ip != r.IP {
			if err := finishAddress(); err != nil {
				return err
			}
			out.Addresses++
			firstSeen = r.InputOrder
			ip, other, attacked = r.IP, false, false
		} else if scope != r.Scope || len(visit) > 0 && r.Time.Sub(visit[len(visit)-1].Time) > visitGap {
			if err := finish(false); err != nil {
				return err
			}
		}
		scope = r.Scope
		firstSeen = min(firstSeen, r.InputOrder)
		n := weight(r)
		if n > limits.visit {
			return errors.New("one record exceeds the analysis batch size")
		}
		if used+n > limits.visit {
			if err := finish(true); err != nil {
				return err
			}
		}
		baseline.Classify(&r)
		if watch != nil && watch.observe(&r) {
			watched = true
		}
		used += n
		visit = append(visit, r)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := finishAddress(); err != nil {
		return nil, err
	}
	if checked != stats.Requests {
		return nil, errors.New("incomplete sort, refusing to report partial results")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if o.ExperimentalAI && progress != nil {
		progress("Naming", "the frameworks behind "+safe.Count(out.Visits)+" visits")
	}
	out.Review = review.Report()
	if err = timeline.addGroups(ctx, files, o, out.Review.Rotations); err != nil {
		return nil, err
	}
	if watch != nil {
		out.Watch = watch.stats
	}
	out.Timeline = timeline
	if len(out.Flagged) > 0 {
		if err := detect.Link(out.Flagged, probes); err != nil {
			// An experimental evidence budget cannot change exit codes.
			out.Omitted++
		}
		slices.SortStableFunc(out.Flagged, rank)
	}
	slices.SortStableFunc(out.Hinted, rank)
	return out, ctx.Err()
}

func rank(a, b *detect.Visit) int {
	if (a.Verdict == detect.Agent) != (b.Verdict == detect.Agent) {
		if a.Verdict == detect.Agent {
			return -1
		}
		return 1
	}
	if (a.Confidence == "high") != (b.Confidence == "high") {
		if a.Confidence == "high" {
			return -1
		}
		return 1
	}
	if a.AttackRequests != b.AttackRequests {
		return b.AttackRequests - a.AttackRequests
	}
	return strings.Compare(a.IP, b.IP)
}
