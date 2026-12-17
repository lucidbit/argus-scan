package scan

import (
	"cmp"
	"crypto/sha256"
	"strings"
	"time"

	"github.com/lucidbit/argus-scan/internal/logs"
	"github.com/lucidbit/argus-scan/internal/triage"
)

// Joins are decided only after reading every source. A later reuse of
// the ID must invalidate a promising pair, even across sorted disk runs.
type Correlation struct {
	Joined    int     `json:"joined"`
	Ambiguous int     `json:"ambiguous_ids"`
	Unindexed int     `json:"unindexed_observations"`
	Omitted   int     `json:"omitted_examples"`
	Examples  []Match `json:"examples"`
}

type Match struct {
	Joined       bool            `json:"joined"`
	Reason       string          `json:"reason"`
	Observations []triage.Record `json:"observations"`
}

type observation struct {
	evidence               triage.Record
	order                  int
	target, agent, referer [32]byte
	headers                headerValues
	edge, origin           bool
}

// Only the temporary index needs these fields. Keep raw values out of
// EdgeObservation, which also appears in the redacted reports.
type headerValues struct{ agent, referer string }
type joinedRecord struct {
	edge   *logs.EdgeObservation
	origin *logs.OriginObservation
	headerValues
}

type pair struct {
	first         observation
	second, third *observation
}
type joinIndex struct {
	idLimit     int
	ids         map[[32]byte]*pair
	repeated    []*pair
	unindexed   int
	skip        map[int]bool
	related     map[int]joinedRecord
	headerBytes int
}

const maxIDs = triage.DefaultJoinIDs
const maxHeaderBytes = 8 << 20

func (j *joinIndex) observe(r *logs.Request) {
	// CloudFront identifiers are useful evidence but have no matching
	// origin ID mapping. Do not spend the bounded join index on them.
	if r.RequestID == "" || r.Host == "" || r.IDKind == "cloudfront" {
		return
	}
	if j.ids == nil {
		j.ids = make(map[[32]byte]*pair)
	}
	k := sha256.Sum256([]byte(r.Host + "\x00" + r.IDKind + "\x00" + r.RequestID))
	p := j.ids[k]
	if p == nil && len(j.ids) >= cmp.Or(j.idLimit, maxIDs) {
		// Previously admitted IDs are still checked for conflicts.
		j.unindexed++
		return
	}
	if p != nil && p.third != nil {
		return
	}
	o := observation{evidence: triage.Evidence(r), order: r.InputOrder, edge: r.AtEdge(), origin: r.AtOrigin(),
		target: sha256.Sum256([]byte(r.IP + "\x00" + r.Method + "\x00" + r.URI()))}
	if r.Client() != "-" {
		o.agent = sha256.Sum256([]byte(r.Agent))
	}
	if r.HasReferer() {
		o.referer = sha256.Sum256([]byte(r.Referer))
	}
	// Only an origin without a final outcome can become the secondary
	// record. Avoid retaining raw headers on complete origin records.
	if (o.edge || o.origin && o.evidence.OriginStatus == 0) && j.headerBytes+len(r.Agent)+len(r.Referer) <= maxHeaderBytes {
		o.headers = headerValues{strings.Clone(r.Agent), strings.Clone(r.Referer)}
		j.headerBytes += len(r.Agent) + len(r.Referer)
	}
	switch {
	case p == nil:
		j.ids[k] = &pair{first: o}
	case p.second == nil:
		p.second = &o
		j.repeated = append(j.repeated, p)
	default:
		p.third = &o
	}
}

func conflict(edge, origin *observation, stats *logs.Stats) string {
	a, b := edge.evidence, origin.evidence
	switch {
	case !edge.edge || !origin.origin || a.FileNumber == b.FileNumber:
		return "The ID does not identify one edge and one origin record in separate sources."
	case stats.Files[a.FileNumber-1].SHA256 == "" || stats.Files[b.FileNumber-1].SHA256 == "":
		return "A source could not be verified."
	case stats.Files[a.FileNumber-1].Skipped > 0 || stats.Files[b.FileNumber-1].Skipped > 0:
		return "Skipped lines in a source prevent verifying a unique pair."
	case edge.target != origin.target || a.Method == "" || a.URI == "":
		return "The same ID has conflicting client, method or request target."
	case edge.agent != [32]byte{} && origin.agent != [32]byte{} && edge.agent != origin.agent,
		edge.referer != [32]byte{} && origin.referer != [32]byte{} && edge.referer != origin.referer:
		return "The same ID has conflicting client headers."
	case a.Precision == "minute" || b.Precision == "minute" || a.Time.Sub(b.Time).Abs() > 5*time.Second:
		return "The timestamps are too coarse or more than five seconds apart."
	case a.EdgeAction == "block" || a.OriginStatus > 0 && b.OriginStatus > 0 && a.OriginStatus != b.OriginStatus:
		return "The same ID has conflicting edge and origin outcomes."
	}
	return ""
}

// Use the origin unless only the edge recorded a final response. Choosing
// the representative before the sorted pass preserves its time and scope.
func (j *joinIndex) link(edge, origin *observation) string {
	primary, other := origin, edge
	if s := edge.evidence.Status; s != nil && *s >= 200 && edge.evidence.OriginStatus == 0 && origin.evidence.OriginStatus == 0 {
		primary, other = edge, origin
	}
	a := other.evidence
	ref := logs.JoinedSource{Where: a.Where, FileNumber: a.FileNumber, Line: a.Line, Offset: a.Offset, Time: a.Time,
		Precision: a.Precision, Point: a.Point, Peer: a.Peer, Size: a.Size}
	var link joinedRecord
	if other.agent != [32]byte{} && primary.agent == [32]byte{} {
		link.agent, ref.SuppliedAgent = other.headers.agent, true
	}
	if other.referer != [32]byte{} && primary.referer == [32]byte{} {
		link.referer, ref.SuppliedReferer = other.headers.referer, true
	}
	if ref.SuppliedAgent && link.agent == "" || ref.SuppliedReferer && link.referer == "" {
		return "The join header budget was reached. Keep both observations to preserve header evidence."
	}
	if other == edge {
		link.edge = &logs.EdgeObservation{JoinedSource: ref, Action: a.EdgeAction, Status: a.Status, OriginStatus: a.OriginStatus}
	} else {
		link.origin = &logs.OriginObservation{JoinedSource: ref, Status: a.Status}
	}
	j.skip[other.order] = true
	j.related[primary.order] = link
	return ""
}

func (j *joinIndex) apply(r *logs.Request) {
	if link, ok := j.related[r.InputOrder]; ok {
		r.Edge, r.LinkedOrigin = link.edge, link.origin
		if link.agent != "" {
			r.Agent = link.agent
		}
		if link.referer != "" {
			r.Referer = link.referer
		}
		delete(j.related, r.InputOrder)
	}
}

func (j *joinIndex) decide(stats *logs.Stats) Correlation {
	report := Correlation{Unindexed: j.unindexed, Examples: []Match{}}
	if len(j.repeated) > 0 {
		j.skip = map[int]bool{}
		j.related = map[int]joinedRecord{}
	}
	for _, p := range j.repeated {
		edge, origin := &p.first, p.second
		if origin.edge {
			edge, origin = origin, edge
		}
		reason := conflict(edge, origin, stats)
		if p.third != nil {
			reason = "The ID was reused more than twice. No unique pair exists."
		} else if reason == "" {
			reason = j.link(edge, origin)
		}
		ok := reason == ""
		if ok {
			report.Joined++
			reason = "Unique cross-source ID with matching host, client, method, target and compatible times."
		} else {
			report.Ambiguous++
		}
		if len(report.Examples) < 100 {
			records := []triage.Record{p.first.evidence, p.second.evidence}
			if p.third != nil {
				records = append(records, p.third.evidence)
			}
			report.Examples = append(report.Examples, Match{Joined: ok, Reason: reason, Observations: records})
		} else {
			report.Omitted++
		}
	}
	j.ids, j.repeated = nil, nil
	stats.Requests -= report.Joined
	return report
}
