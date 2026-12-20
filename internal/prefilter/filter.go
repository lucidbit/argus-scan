// Package prefilter skips a regexp only when a match is impossible.
// Derive necessary literal alternatives from the compiled rule's source so
// changing a rule never requires editing a separate list of exceptions.
package prefilter

import (
	"regexp"
	"regexp/syntax"
	"strings"
	"unicode"
)

type Filter []string

// never is the filter of an expression that cannot match ASCII text, such
// as a literal soft hyphen. Folded ASCII text never contains its byte.
var never = Filter{"\xff"}

func isNever(f Filter) bool { return len(f) == 1 && f[0] == never[0] }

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

// asciiImpossible reports a literal that no ASCII text can match, even
// with case folding: some non-ASCII runes fold to ASCII letters, such as the
// Kelvin sign to k.
func asciiImpossible(r *syntax.Regexp) bool {
	for _, c := range r.Rune {
		if c < 0x80 {
			continue
		}
		if r.Flags&syntax.FoldCase == 0 {
			return true
		}
		ascii := false
		for f := unicode.SimpleFold(c); f != c; f = unicode.SimpleFold(f) {
			ascii = ascii || f < 0x80
		}
		if !ascii {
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
		if asciiImpossible(r) {
			return never
		}
	case syntax.OpCharClass:
		// The parser has already added the case-folded runes to the class.
		for i := 0; i < len(r.Rune); i += 2 {
			if r.Rune[i] < 0x80 {
				return nil
			}
		}
		if len(r.Rune) > 0 {
			return never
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
			f := required(child)
			if isNever(f) {
				return never
			}
			if len(f) > 0 {
				n := min(32, len(f[0])) * 64 / len(f)
				if n > score {
					best, score = f, n
				}
			}
		}
		return best
	case syntax.OpAlternate:
		// A branch that cannot match ASCII text adds nothing to the test.
		var union Filter
		for _, child := range r.Sub {
			f := required(child)
			if isNever(f) {
				continue
			}
			if len(f) == 0 || len(union)+len(f) > 64 {
				return nil
			}
			union = append(union, f...)
		}
		if union == nil {
			return never
		}
		return union
	}
	return nil
}
