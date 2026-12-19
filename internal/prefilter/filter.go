// Package prefilter skips a regexp only when a match is impossible.
// Derive necessary literal alternatives from the compiled rule's source so
// changing a rule never requires editing a separate list of exceptions.
package prefilter

import (
	"math"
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

// selectivity estimates how rarely a filter admits ordinary text: longer
// literals are rarer, and every alternative admits more. Characters other
// than letters, digits and common URL punctuation count double.
func selectivity(f Filter) float64 {
	shortest := math.MaxInt
	for _, s := range f {
		weight := 0
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("/.-_=&?%+:", c) >= 0 {
				weight++
			} else {
				weight += 2
			}
		}
		shortest = min(shortest, weight)
	}
	return float64(shortest) - math.Log(float64(len(f)))/math.Log(26)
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
		// The parser has already added the case-folded runes to the class,
		// and filters only test ASCII text, so non-ASCII runes add nothing.
		// A class without ASCII cannot match, and a small class of ASCII
		// characters, such as [;|`], needs one of them.
		var f Filter
		ascii := false
		for i := 0; i+1 < len(r.Rune); i += 2 {
			lo, hi := r.Rune[i], r.Rune[i+1]
			if lo >= 0x80 {
				continue
			}
			if ascii = true; hi >= 0x80 || hi-lo > 4 {
				return nil
			}
			for c := lo; c <= hi; c++ {
				if s := Fold(string(c)); s != "" && !contains(f, s) {
					f = append(f, s)
				}
			}
			if len(f) > 4 {
				return nil
			}
		}
		if !ascii && len(r.Rune) > 0 {
			return never
		}
		return f
	case syntax.OpCapture, syntax.OpPlus, syntax.OpRepeat:
		if r.Op != syntax.OpRepeat || r.Min > 0 {
			return required(r.Sub[0])
		}
	case syntax.OpConcat:
		// Every part is required. Choose the most selective test.
		var best Filter
		score := math.Inf(-1)
		for _, child := range r.Sub {
			f := required(child)
			if isNever(f) {
				return never
			}
			if len(f) > 0 {
				if n := selectivity(f); n > score {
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
			for _, s := range f {
				if !contains(union, s) {
					union = append(union, s)
				}
			}
		}
		if union == nil {
			return never
		}
		return union
	}
	return nil
}

func contains(f Filter, s string) bool {
	for _, v := range f {
		if v == s {
			return true
		}
	}
	return false
}
