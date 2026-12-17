package report

import (
	"encoding/json"
	"io"
	"time"

	"github.com/lucidbit/argus-scan/internal/scan"
	"github.com/lucidbit/argus-scan/internal/triage"
)

// Events emits findings as they become available. A final summary marks a
// complete stream, even when the inputs themselves have partial coverage.
type Events struct{ enc *json.Encoder }

func NewEvents(w io.Writer) *Events { return &Events{json.NewEncoder(w)} }

type eventHeader struct {
	Type      string    `json:"type"`
	Tool      string    `json:"tool"`
	Version   string    `json:"version"`
	Timestamp time.Time `json:"@timestamp"`
}

func (e *Events) Incident(v *triage.Incident) error {
	return e.enc.Encode(struct {
		eventHeader
		Rule string `json:"rule"`
		*triage.Incident
	}{eventHeader{"incident", "argus", Version, v.First}, v.Checks[0].ID, v})
}

func (e *Events) Finish(r *scan.Result) error {
	for i := range r.Review.Rotations {
		g := &r.Review.Rotations[i]
		if err := e.enc.Encode(struct {
			eventHeader
			*triage.Rotation
		}{eventHeader{"rotation", "argus", Version, g.First}, g}); err != nil {
			return err
		}
	}
	summary := lineSummary(r)
	summary["type"], summary["tool"], summary["version"] = "summary", "argus", Version
	return e.enc.Encode(summary)
}
