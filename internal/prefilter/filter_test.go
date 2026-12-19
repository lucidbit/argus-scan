package prefilter

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

func FuzzNecessary(f *testing.F) {
	for _, s := range []string{"ab", "ABC", "foo 789", "xxK", "K", "", "FOObar", "β"} {
		f.Add(s)
	}
	var tests []struct {
		re     *regexp.Regexp
		filter Filter
	}
	for _, s := range []string{`(?i)ab|foo`, `(?i)(foo|ab)c?`, `(?i)(a|b)?K`, `(?i)ab{0,2}`, `(?i)foo\s+\d+`, `(?:ab|cd){1,2}`, `(?i)β`, `(?i)foo.*bar`, `(?i)^([a-z]+|#)?$`,
		`(?i)\x{212A}`, `(?i)\x{17F}x`, `\x{AD}d`, `(?i)(?:\x{AD}|\\xad)[dns]`, `(?:"|\x{FFFD}[gh])z`, `(?i)(?:é|ÿ)q|zz`} {
		re := regexp.MustCompile(s)
		tests = append(tests, struct {
			re     *regexp.Regexp
			filter Filter
		}{re, New(re)})
	}
	f.Fuzz(func(t *testing.T, input string) {
		for _, tc := range tests {
			if !tc.filter.Possible(Fold(input)) && tc.re.MatchString(input) {
				t.Fatal("discarded valid match", tc.re)
			}
		}
	})
}

// Folding and non-ASCII literals decide whether ASCII text can match.
func TestNonASCIILiterals(t *testing.T) {
	for _, tc := range []struct {
		expr string
		want Filter
	}{
		{`\x{AD}d`, never},
		{`(?i)\x{AD}d`, never},
		{`(?i)\x{212A}`, Filter{"k"}}, // the Kelvin sign folds to k
		{`(?i)\x{17F}`, Filter{"s"}},  // and the long s to s
		{`(?i)(?:\x{AD}|\\xad)[dns]`, Filter{`\xad`}},
		{`(?:"|\x{FFFD}[gh]|\x{A1}[\x{A8}\x{B1}])x`, Filter{`"`}},
		{`(?:é|ü)`, never},
	} {
		got := New(regexp.MustCompile(tc.expr))
		if strings.Join(got, "|") != strings.Join(tc.want, "|") || (got == nil) != (tc.want == nil) {
			t.Errorf("%s: %q, want %q", tc.expr, got, tc.want)
		}
	}
	if Filter(never).Possible(Fold("plain ascii text")) {
		t.Error("never matched ASCII text")
	}
	if NewSet(never).Append(nil, "any ASCII text at all") != nil {
		t.Error("the set found the never literal")
	}
}

func TestSetFindsEveryLiteral(t *testing.T) {
	literals := []string{"he", "she", "his", "hers", "/moveitisapi/", "", "x", "Upper"}
	s := NewSet(literals)
	for _, tc := range []struct {
		text string
		want []int
	}{
		{"ushers", []int{0, 1, 3}},
		{"/MOVEitISAPI/moveitisapi.dll", []int{4}},
		{"his hex", []int{0, 2, 6}},
		{"UPPER case", []int{7}},
		{"nothing here", []int{0}},
		{"", nil},
	} {
		found := make([]bool, s.Len())
		for _, id := range s.Append(nil, tc.text) {
			found[id] = true
		}
		for i := range literals {
			want := false
			for _, w := range tc.want {
				want = want || w == i
			}
			if found[i] != want {
				t.Errorf("%q: literal %q found=%t, want %t", tc.text, literals[i], found[i], want)
			}
		}
	}
}

// The automaton must agree with a substring test on every input.
func FuzzSet(f *testing.F) {
	literals := []string{"ab", "abc", "bca", "/vpns/", "..;/", "c", "aaa", "%2e"}
	s := NewSet(literals)
	for _, seed := range []string{"abca", "/VPN/../VPNS/x", "aaaa", "..;/x", "", "%2E%2e"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		found := make([]bool, s.Len())
		for _, id := range s.Append(nil, text) {
			found[id] = true
		}
		lower := strings.ToLower(text)
		for i, lit := range literals {
			if want := strings.Contains(lower, lit); found[i] != want {
				t.Fatalf("%q: %q found=%t, want %t", text, lit, found[i], want)
			}
		}
	})
}

// A filter prefers long literals and few alternatives, so a common short
// literal such as "=" or "p" does not stand for a whole rule.
func TestFilterChoice(t *testing.T) {
	for pattern, want := range map[string]Filter{
		`(?is)(?:^|\n)(?:cmd|exec|shell)=\s*id`:         {"cmd", "exec", "shell"},
		`(?i)(?:[;|]|&&)\s*(?:id|ls|ping|pwd|python)\b`: {";", "|", "&&"},
		`(?i)/\.(?:env|git/config)`:                     {"env", "git/config"},
		`(?i)foo\d+bar`:                                 {"foo"},
		`[a-z]x`:                                        {"x"},
		`\sx`:                                           {"x"},
	} {
		if got := New(regexp.MustCompile(pattern)); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", pattern, got, want)
		}
	}
}
