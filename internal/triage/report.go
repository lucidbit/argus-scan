package triage

import (
	"cmp"
	"container/heap"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lucidbit/argus-scan/internal/detect"
	"github.com/lucidbit/argus-scan/internal/exploits"
	"github.com/lucidbit/argus-scan/internal/logs"
	"github.com/lucidbit/argus-scan/internal/safe"
)

const (
	ARTEXUA = "ARTEX-UA"

	low      = "low"
	medium   = "medium"
	high     = "high"
	critical = "critical"
)

// Fields are copied after redaction. Long inputs cannot pin the source
// buffer in the bounded report queue.
// Scope returns the application and observation point that visits and
// rotation groups record for a request.
func Scope(r *logs.Request) (application, point string) {
	return field(r.Host, 255), field(r.Point, 40)
}

func field(s string, n int) string {
	s = safe.Text(s)
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "") + "…"
	}
	return strings.Clone(s)
}

type Record struct {
	Peer         string                  `json:"peer"`
	FileNumber   int                     `json:"source"`
	Line         int                     `json:"line"`
	Offset       int64                   `json:"offset"`
	Point        string                  `json:"observation_point"`
	Precision    string                  `json:"time_precision"`
	RequestID    string                  `json:"request_id,omitempty"`
	IDKind       string                  `json:"id_kind,omitempty"`
	EdgeAction   string                  `json:"edge_action,omitempty"`
	EdgeStatus   *int                    `json:"edge_status,omitempty"`
	Edge         *logs.EdgeObservation   `json:"edge,omitempty"`
	LinkedOrigin *logs.OriginObservation `json:"joined_origin,omitempty"`
	IP           string                  `json:"ip"`
	Where        string                  `json:"where"`
	Time         time.Time               `json:"time"`
	Method       string                  `json:"method"`
	URI          string                  `json:"uri"`
	Outcome      string                  `json:"outcome"`
	Status       *int                    `json:"status"`
	OriginStatus int                     `json:"origin_status,omitempty"`
	Win32Status  int64                   `json:"win32_status,omitempty"`
	Size         *int64                  `json:"size"`
	Duration     int64                   `json:"duration_ms,omitempty"`

	// UserAgent contains only the matched product/version or script token.
	UserAgent string `json:"user_agent,omitempty"`
}

func record(r *logs.Request) Record { return Evidence(r) }

// Evidence removes secrets and detaches retained strings from the raw record.
func Evidence(r *logs.Request) Record {
	e := Record{
		Peer: field(r.ObservedPeer(), 100), FileNumber: r.FileNumber, Line: r.Line, Offset: r.Offset,
		Point: field(r.Point, 40), Precision: strings.Clone(r.Precision), RequestID: field(r.RequestID, 128), IDKind: strings.Clone(r.IDKind),
		EdgeAction: strings.Clone(r.EdgeAction), Edge: r.Edge, LinkedOrigin: r.LinkedOrigin,
		IP: field(r.IP, 100), Where: field(r.File, 512) + ":" + strconv.Itoa(r.Line),
		Time: r.Time, Method: field(r.Method, 20), URI: field(r.URI(), 256),
		Outcome: outcome(r), OriginStatus: r.Origin(), Win32Status: r.Win32Status, Duration: r.DurationMS,
	}
	if r.Status >= 0 {
		s := r.Status
		e.Status = &s
		if r.AtEdge() {
			e.EdgeStatus = &s
		}
	}
	if r.Size >= 0 {
		n := r.Size
		e.Size = &n
	}
	return e
}

// Check.Priority is the rule's raw severity, retained under its original JSON key.
type Check struct {
	ID       string  `json:"id"`
	Priority string  `json:"priority"`
	Reason   string  `json:"reason"`
	Evidence Record  `json:"evidence"`
	Before   *Record `json:"before,omitempty"`
}
type Incident struct {
	detect.Attribution
	Severity        string         `json:"severity"`
	SeverityReason  string         `json:"severity_reason"`
	PriorityReason  string         `json:"priority_reason"`
	Blocked         int            `json:"edge_blocked"`
	OriginResponses int            `json:"origin_responses"`
	PhaseEvidence   *Record        `json:"priority_evidence,omitempty"`
	IP              string         `json:"ip"`
	Application     string         `json:"application"`
	Point           string         `json:"observation_point"`
	First           time.Time      `json:"first"`
	Last            time.Time      `json:"last"`
	Priority        string         `json:"priority"`
	Requests        int            `json:"requests"`
	Matched         int            `json:"matched_requests"`
	Responses       map[string]int `json:"matched_outcomes"`
	Bytes           int64          `json:"observed_2xx_bytes"`
	Checks          []Check        `json:"checks"`
	Exploits        []Exploit      `json:"exploits,omitempty"`
	Related         []Related      `json:"related,omitempty"`
	Next            string         `json:"next_step"`
}

type Report struct {
	Total           int            `json:"total"`
	Omitted         int            `json:"omitted"`
	Severities      map[string]int `json:"severities"`
	Priorities      map[string]int `json:"priorities"`
	Incidents       []Incident     `json:"incidents"`
	Rotations       []Rotation     `json:"possible_ip_rotation"`
	RotationTotal   int            `json:"rotation_total"`
	RotationOmitted int            `json:"rotation_omitted"`
	CatchAll        int            `json:"catch_all_responses"`
	Limits          []string       `json:"limited_checks"`
}

func priority(p string) int {
	switch p {
	case critical:
		return 4
	case high:
		return 3
	case medium:
		return 2
	case low:
		return 1
	}
	return 0
}

// ARTEX-UA is appended after the behavior checks. It must not displace
// existing findings from a bounded review or change their relative rank.
func (v *Incident) rankedChecks() int {
	n := len(v.Checks)
	if n > 0 && v.Checks[n-1].ID == ARTEXUA {
		return n - 1
	}
	return n
}

// exploitOutcome orders visits with equal ratings: a likely exploit success
// before a possible one, before none.
func (v *Incident) exploitOutcome() int {
	outcome := 0
	for _, x := range v.Exploits {
		switch {
		case x.LikelySuccess > 0:
			return 2
		case x.PossibleSuccess > 0:
			outcome = 1
		}
	}
	return outcome
}

func rank(a, b Incident) int {
	return cmp.Or(cmp.Compare(priority(b.Priority), priority(a.Priority)),
		cmp.Compare(priority(b.Severity), priority(a.Severity)),
		cmp.Compare(b.exploitOutcome(), a.exploitOutcome()),
		cmp.Compare(b.rankedChecks(), a.rankedChecks()), cmp.Compare(b.Matched, a.Matched),
		a.First.Compare(b.First), strings.Compare(a.IP, b.IP), strings.Compare(a.Application, b.Application), strings.Compare(a.Point, b.Point))
}

// Discard the lowest-ranked incident first. Keep totals for both ratings even
// if the input produces millions of independent leads.
type queue []Incident

func (q queue) Len() int           { return len(q) }
func (q queue) Less(i, j int) bool { return rank(q[i], q[j]) > 0 }
func (q queue) Swap(i, j int)      { q[i], q[j] = q[j], q[i] }
func (q *queue) Push(v any)        { *q = append(*q, v.(Incident)) }
func (q *queue) Pop() any {
	a := *q
	i := len(a) - 1
	v := a[i]
	a[i] = Incident{}
	*q = a[:i]
	return v
}

type Options struct {
	Keyword string
	Watch   *Watch
	Stream  bool
	Config  *Config
}

type Analyzer struct {
	// finished keeps exploit visits at IIS observation points, to link the
	// HTTP.sys and IIS visits of one client. Bounded.
	finished map[string][]Incident
	labels   map[string]bool
	pathInfo map[string]*pathInfo
	// agentTasks keeps the task markers of recent client labels. Bounded.
	agentTasks map[string][]string
	options    Options
	baseline   *Baseline
	rotation   collector
	report     Report
	items      queue
	visit      *activity
}

func New(b *Baseline, o Options) *Analyzer {
	if o.Config == nil {
		o.Config = DefaultConfig()
	}
	return &Analyzer{options: o, baseline: b, rotation: collector{config: o.Config}, report: Report{
		Severities: map[string]int{}, Priorities: map[string]int{},
		Incidents: []Incident{}, Rotations: []Rotation{}, Limits: []string{},
	}}
}

func (a *Analyzer) limited(name string) {
	if !slices.Contains(a.report.Limits, name) {
		a.report.Limits = append(a.report.Limits, name)
	}
}

// FinishVisit returns one complete finding, including all analysis segments.
// Streaming callers consume it immediately instead of building a ranked queue.
func (a *Analyzer) FinishVisit() *Incident {
	return a.FinishAssessedVisit(nil)
}

// FinishAssessedVisit attaches the assessment before the incident is copied
// into the ranked queue or passed to a streaming consumer.
func (a *Analyzer) FinishAssessedVisit(assessment *detect.Visit) *Incident {
	v := a.visit
	a.visit = nil
	if v == nil {
		return nil
	}
	v.finish()
	if v.limited {
		a.limited("visit state")
	}
	if len(v.rules) == 0 && v.artex == nil {
		return nil
	}
	item := &v.incident
	for _, check := range v.rules {
		item.Checks = append(item.Checks, check)
	}
	// A named exploit leads the checks of its level.
	named := func(c Check) int {
		if v.namedExploit(c.ID) {
			return 1
		}
		return 0
	}
	slices.SortFunc(item.Checks, func(x, y Check) int {
		return cmp.Or(cmp.Compare(priority(y.Priority), priority(x.Priority)), cmp.Compare(named(y), named(x)), x.Evidence.Time.Compare(y.Evidence.Time), strings.Compare(x.ID, y.ID))
	})
	// Keep the original primary rule even when the marker arrived first.
	if v.artex != nil {
		item.Checks = append(item.Checks, *v.artex)
		if len(v.rules) == 0 {
			// A login alone does not corroborate a client label.
			item.PhaseEvidence = nil
		}
	}
	// Routine activity can lower the visit rating without removing checks.
	item.Severity, item.SeverityReason = item.Checks[0].Priority, item.Checks[0].Reason
	routine := v.routine.explanation(v)
	if routine != "" {
		item.Severity, item.SeverityReason = low, routine
	}
	item.Priority, item.PriorityReason = v.investigationPriority(routine)
	item.Next = "Compare the cited requests with the application's audit log and authorized test schedule."
	if v.rules["LOGIN-AFTER-FAIL"].ID != "" || v.rules["AUTH-FAIL"].ID != "" || v.rules["LOGIN-CHANGE"].ID != "" {
		item.Next = "Check the identity provider for successful authentication and compare the account and session times."
	} else if item.Responses["2xx"] > 0 || item.Bytes >= 10_000_000 || v.rules["EXFIL-VOLUME"].ID != "" {
		item.Next = "Check application and storage audit logs for the response contents and access decision. HTTP status alone cannot confirm disclosure."
	} else if item.Responses["catch-all"] > 0 {
		item.Next = "Compare the response with the site's default page before inferring access."
	}
	if item.Exploits = v.exploitSummary(); len(item.Exploits) > 0 {
		item.Next = v.exploits[item.Exploits[0].Check].hit.Signature.Next
		for _, x := range item.Exploits {
			if x.Level == exploits.Exploit {
				item.Next = v.exploits[x.Check].hit.Signature.Next
				break
			}
		}
		if headers := v.unloggedHeaders(); len(headers) > 0 {
			item.Next += " Log the request header " + strings.Join(headers, ", ") + " with an IIS custom field to record later commands."
		}
		a.linkFinished(item)
	}
	item.Attribution = assessment.Attribution(item.Matched)
	a.report.Total++
	a.report.Severities[item.Severity]++
	a.report.Priorities[item.Priority]++
	if a.options.Stream {
		return item
	}
	if len(a.items) < a.options.Config.MaxVisits {
		heap.Push(&a.items, *item)
	} else if rank(*item, a.items[0]) < 0 {
		a.items[0] = *item
		heap.Fix(&a.items, 0)
	}
	return item
}

// linkFinished links a visit to earlier visits by the same client at the
// other IIS observation point. The event stream can only link backwards.
func (a *Analyzer) linkFinished(item *Incident) {
	if sameServer[item.Point] == "" {
		return
	}
	gap := time.Duration(a.options.Config.VisitGapMinutes) * time.Minute
	key := relatedKey(item)
	for i := range a.finished[key] {
		if related(item, &a.finished[key][i], gap) {
			link(item, &a.finished[key][i])
		}
	}
	if a.finished == nil {
		a.finished = map[string][]Incident{}
	}
	if len(a.finished) < 1<<16 && len(a.finished[key]) < 8 {
		a.finished[key] = append(a.finished[key], Incident{IP: item.IP, Application: item.Application, Point: item.Point,
			First: item.First, Last: item.Last, Requests: item.Requests, Exploits: item.Exploits})
	}
}

func (a *Analyzer) Report() Report {
	a.FinishVisit()
	if a.baseline.PageLimit {
		a.limited("catch-all size index")
	}
	if a.baseline.RouteLimit {
		a.limited("route size and client index")
	}
	if len(a.items) > 0 {
		slices.SortFunc(a.items, rank)
		a.report.Incidents = a.items
		// A retained visit also links forward to the later visits.
		gap := time.Duration(a.options.Config.VisitGapMinutes) * time.Minute
		byKey := map[string][]int{}
		for i := range a.items {
			if v := &a.items[i]; len(v.Exploits) > 0 && sameServer[v.Point] != "" {
				byKey[relatedKey(v)] = append(byKey[relatedKey(v)], i)
			}
		}
		for _, list := range byKey {
			for _, i := range list {
				for _, j := range list {
					if related(&a.items[i], &a.items[j], gap) {
						link(&a.items[i], &a.items[j])
					}
				}
			}
		}
	}
	if !a.options.Stream {
		a.report.Omitted = a.report.Total - len(a.items)
	}
	// Count distinct groups before limiting evidence. Candidate saturation
	// is a separate limit and may prevent discovery of additional groups.
	groups := a.rotation.groups()
	a.report.RotationTotal = len(groups)
	if n := a.options.Config.MaxGroups; !a.options.Stream && len(groups) > n {
		groups = slices.Clone(groups[:n])
	}
	a.report.Rotations = groups
	a.report.RotationOmitted = a.report.RotationTotal - len(groups)
	if a.rotation.limited {
		a.limited("IP rotation")
	}
	return a.report
}
