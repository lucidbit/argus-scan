package hunt

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Comparison joins verdicts by rule ID while both sides still refer to the
// same logical request. An added or removed rule has no transition matrix.
type Comparison struct {
	NativeOnly    int       `json:"native_only_before"`
	OptionalOnly  int       `json:"optional_only_before"`
	Overlap       int       `json:"overlap_before"`
	Before        []Source  `json:"before_content"`
	Changes       []*Change `json:"changes"`
	MatchedBefore int       `json:"matched_before"`
	Gained        int       `json:"gained"`
	Lost          int       `json:"lost"`
	Omitted       int       `json:"examples_omitted"`
	kept          int
}

type ChangedExample struct {
	Number int    `json:"example"`
	Before string `json:"before"`
	After  string `json:"after"`
}
type RuleChange struct {
	ChangedExamples []ChangedExample `json:"changed_examples,omitempty"`
	ID              string           `json:"id"`
	Kind            string           `json:"change"`
	Old             int              `json:"old_revision,omitempty"`
	New             int              `json:"new_revision,omitempty"`
	NewFields       []string         `json:"new_fields,omitempty"`
	Advice          bool             `json:"advice_changed,omitempty"`
}

type Change struct {
	RuleChange
	Before      *Coverage      `json:"before,omitempty"`
	After       *Coverage      `json:"after,omitempty"`
	Transitions map[string]int `json:"transitions,omitempty"`
	Examples    []Delta        `json:"examples,omitempty"`
	prior       *Rule
	index       int
}

type Delta struct {
	Transition string   `json:"transition"`
	Evidence   Record   `json:"request"`
	Missing    []string `json:"missing,omitempty"`
	Fields     []string `json:"fields,omitempty"`
}

func (r *Review) Compare(old *Catalog) error {
	if len(old.Content) != 1 || len(r.Content) != 1 || old.Content[0].Namespace != r.Content[0].Namespace {
		return errors.New("compare two sources in the same namespace")
	}
	d := &Comparison{Before: old.Content}
	byID := map[string]*Change{}
	for _, rule := range old.Rules {
		x := &Change{RuleChange: RuleChange{ID: rule.ID, Kind: "removed", Old: rule.Revision}, prior: rule, Before: &Coverage{ID: rule.ID}}
		d.Changes = append(d.Changes, x)
		byID[rule.ID] = x
	}
	for i, rule := range r.Active.Rules {
		x := byID[rule.ID]
		if x == nil {
			x = &Change{RuleChange: RuleChange{ID: rule.ID, Kind: "added", NewFields: rule.Fields()}}
			d.Changes = append(d.Changes, x)
		} else {
			p := x.prior
			x.Kind = "unchanged"
			if rule.Digest != p.Digest {
				if rule.Revision == p.Revision {
					return fmt.Errorf("%s changed without a new revision. Increment revision before comparing", rule.ID)
				}
				x.Kind = "modified"
				if rule.Revision < p.Revision {
					x.Kind = "downgrade"
				}
			}
			if rule.Digest != p.Digest {
				for i, ex := range p.Examples {
					v, err := ex.Request.view()
					if err != nil {
						return err
					}
					if got := rule.root.eval(&v, nil).value.String(); got != ex.Expect {
						x.ChangedExamples = append(x.ChangedExamples, ChangedExample{i + 1, ex.Expect, got})
					}
				}
			}
			x.Advice = rule.Next != p.Next || rule.Limit != p.Limit || rule.Expected != p.Expected
			x.NewFields = (rule.required &^ p.required).names()
			x.Transitions = map[string]int{}
			for a := miss; a <= unknown; a++ {
				for b := miss; b <= unknown; b++ {
					x.Transitions[transition(a, b)] = 0
				}
			}
		}
		x.index = i
		x.After = &r.Coverage[i]
		x.New = rule.Revision
	}
	slices.SortFunc(d.Changes, func(a, b *Change) int { return strings.Compare(a.ID, b.ID) })
	r.Diff = d
	return nil
}

var pairs = [3][3]string{{"miss_to_miss", "miss_to_match", "miss_to_unknown"}, {"match_to_miss", "match_to_match", "match_to_unknown"}, {"unknown_to_miss", "unknown_to_match", "unknown_to_unknown"}}

func transition(a, b verdict) string { return pairs[a][b] }

func (d *Comparison) compare(v *view, after []evaluation, hits []Hit, native bool) {
	before := false
	for _, x := range d.Changes {
		if x.prior == nil {
			continue
		}
		a := x.prior.root.eval(v, nil)
		x.Before.add(a)
		if a.limited(v) {
			x.Before.Limited++
		}
		before = before || a.value == match
		if x.After == nil {
			continue
		}
		b := after[x.index]
		key := transition(a.value, b.value)
		x.Transitions[key]++
		if a.value == b.value {
			continue
		}
		if d.kept >= 100 {
			d.Omitted++
			continue
		}
		rec := record(v.row)
		var same []int
		for i, y := range x.Examples {
			if y.Transition == key {
				same = append(same, i)
			}
		}
		replace := -1
		if len(same) >= 3 {
			d.Omitted++
			hosts, clients := map[string]int{}, map[string]int{}
			for _, i := range same {
				e := x.Examples[i].Evidence
				hosts[e.Host]++
				clients[e.Client]++
			}
			for _, i := range same {
				e := x.Examples[i].Evidence
				if hosts[rec.Host] == 0 && hosts[e.Host] > 1 || clients[rec.Client] == 0 && clients[e.Client] > 1 && (e.Host == rec.Host || hosts[e.Host] > 1) {
					replace = i
					break
				}
			}
			if replace < 0 {
				continue
			}
		}
		// This is evidence from a comparison, not an exported match.
		// A lost match can have no remaining optional hits.
		rec.Hits = append([]Hit{}, hits...)
		rec.Review = v.outcome()
		ex := Delta{key, rec, (a.missing | b.missing).names(), (a.proof | b.proof).names()}
		if replace >= 0 {
			x.Examples[replace] = ex
		} else {
			x.Examples = append(x.Examples, ex)
			d.kept++
		}
	}
	if before {
		d.MatchedBefore++
		if native {
			d.Overlap++
		} else {
			d.OptionalOnly++
		}
		if len(hits) == 0 {
			d.Lost++
		}
	} else {
		if native {
			d.NativeOnly++
		}
		if len(hits) > 0 {
			d.Gained++
		}
	}
}

func (d *Comparison) partial() bool {
	return slices.ContainsFunc(d.Changes, func(x *Change) bool { return x.Before != nil && (x.Before.Unavailable() || x.Before.Limited > 0) })
}
