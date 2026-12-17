package prefilter

import (
	"regexp"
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
	for _, s := range []string{`(?i)ab|foo`, `(?i)(foo|ab)c?`, `(?i)(a|b)?K`, `(?i)ab{0,2}`, `(?i)foo\s+\d+`, `(?:ab|cd){1,2}`, `(?i)β`, `(?i)foo.*bar`, `(?i)^([a-z]+|#)?$`} {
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
