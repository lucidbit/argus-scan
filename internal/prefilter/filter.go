// Package prefilter skips a regexp only when a match is impossible.
// Derive necessary literal alternatives from the compiled rule's source so
// changing a rule never requires editing a separate list of exceptions.
package prefilter

import (
	"regexp"
	"regexp/syntax"
	"strings"
)

type Filter []string

func New(pattern *regexp.Regexp) Filter {
	node, err := syntax.Parse(pattern.String(), syntax.Perl)
	if err != nil {
		return nil
	}
	return required(node)
}

// Fold returns an empty sentinel for non-ASCII input. Unicode simple
// folding can equate runes with different lowercase representations.
func Fold(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= 128 {
			return ""
		}
	}
	return strings.ToLower(s)
}

func (f Filter) Possible(folded string) bool {
	if folded == "" || len(f) == 0 {
		return true
	}
	for _, s := range f {
		if strings.Contains(folded, s) {
			return true
		}
	}
	return false
}

func required(r *syntax.Regexp) Filter {
	switch r.Op {
	case syntax.OpLiteral:
		if s := Fold(string(r.Rune)); s != "" {
			return Filter{s}
		}
	case syntax.OpCapture, syntax.OpPlus, syntax.OpRepeat:
		if r.Op != syntax.OpRepeat || r.Min > 0 {
			return required(r.Sub[0])
		}
	case syntax.OpConcat:
		// Every part is required. Choose the most selective cheap test.
		var best Filter
		score := 0
		for _, child := range r.Sub {
			if f := required(child); len(f) > 0 {
				n := min(32, len(f[0])) * 64 / len(f)
				if n > score {
					best, score = f, n
				}
			}
		}
		return best
	case syntax.OpAlternate:
		var union Filter
		for _, child := range r.Sub {
			f := required(child)
			if len(f) == 0 || len(union)+len(f) > 64 {
				return nil
			}
			union = append(union, f...)
		}
		return union
	}
	return nil
}
