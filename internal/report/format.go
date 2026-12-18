package report

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lucidbit/argus-scan/internal/detect"
	"github.com/lucidbit/argus-scan/internal/frameworks"
	"github.com/lucidbit/argus-scan/internal/safe"
	"github.com/lucidbit/argus-scan/internal/triage"
)

const (
	width   = 78
	bold    = "1"
	dim     = "2"
	red     = "31"
	green   = "32"
	yellow  = "33"
	cyan    = "36"
	private = "inside your network, or a proxy in front of the server"
	unknown = "unknown: nothing in the log names it"
)

type printer struct {
	lines []string
	color bool
}

func (p *printer) style(s, code string) string {
	if !p.color || code == "" || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (p *printer) add(lines ...string) { p.lines = append(p.lines, lines...) }
func (p *printer) heading(s string)    { p.add("", "  "+p.style(s, bold)) }
func (p *printer) String() string      { return strings.Join(p.lines, "\n") + "\n" }
func length(s string) int              { return utf8.RuneCountInString(s) }
func spaces(n int) string              { return strings.Repeat(" ", max(n, 0)) }

func plural(n int, word string) string {
	if n != 1 {
		if strings.HasSuffix(word, "address") {
			word += "es"
		} else {
			word += "s"
		}
	}
	return safe.Count(n) + " " + word
}

func times(n int) string {
	if n == 1 {
		return "once"
	}
	return plural(n, "time")
}

func cut(s string, n int) string {
	if length(s) > n {
		return safe.Limit(s, n-3) + "..."
	}
	return s
}

func size(n int64) string {
	for _, unit := range []struct {
		name  string
		scale int64
	}{{"GB", 1 << 30}, {"MB", 1 << 20}, {"KB", 1 << 10}} {
		if n >= unit.scale {
			return fmt.Sprintf("%.1f %s", float64(n)/float64(unit.scale), unit.name)
		}
	}
	return fmt.Sprintf("%d B", n)
}

func some(items []string, n int) string {
	if len(items) > n {
		return strings.Join(items[:n], ", ") + ", and " + safe.Count(len(items)-n) + " more"
	}
	return strings.Join(items, ", ")
}

func and(items []string, n int) string {
	if len(items) == 2 {
		return strings.Join(items, " and ")
	}
	return some(items, n)
}

func series(items []string) string {
	if len(items) < 3 {
		return strings.Join(items, " and ")
	}
	return strings.Join(items[:len(items)-1], ", ") + ", and " + items[len(items)-1]
}

func capitalize(s string) string {
	if s == "" {
		return ""
	}
	r, n := utf8.DecodeRuneInString(s)
	return string(unicode.ToUpper(r)) + s[n:]
}

func sentences(parts []string) string {
	var b strings.Builder
	for i, s := range parts {
		if i > 0 {
			b.WriteString(". ")
			s = capitalize(s)
		}
		b.WriteString(s)
	}
	return b.String()
}

func duration(seconds float64) string {
	if seconds < 120 {
		return plural(int(math.RoundToEven(seconds)), "second")
	}
	if seconds < 7200 {
		return plural(int(math.RoundToEven(seconds/60)), "minute")
	}
	return fmt.Sprintf("%.1f hours", seconds/3600)
}

func period(a, b time.Time) string {
	const layout = "2006-01-02 15:04"
	start, end := a.Format(layout), b.Format(layout)
	if start == end {
		return start + " UTC"
	}
	if start[:10] == end[:10] {
		return start + "-" + end[11:] + " UTC"
	}
	return start + " to " + end + " UTC"
}

func span(a, b time.Time, oneDay bool) string {
	layout := "01-02 15:04"
	if oneDay {
		layout = "15:04"
	}
	start := a.Format(layout)
	if a.Truncate(time.Minute) == b.Truncate(time.Minute) {
		return start
	}
	if a.Format(time.DateOnly) == b.Format(time.DateOnly) {
		return start + "-" + b.Format("15:04")
	}
	return start + " to " + b.Format("01-02 15:04")
}

// Split only at ASCII spaces so paths and their answer sizes can be kept
// together with a nonbreaking space in the compact overview.
func wrap(text, first, rest string, limit int, breakLong bool) []string {
	var lines []string
	line := first
	indent := length(first)
	used := indent
	end := func() {
		lines = append(lines, strings.TrimRight(line, " "))
		line = rest
		indent = length(rest)
		used = indent
	}
	for _, word := range strings.Split(text, " ") {
		n := length(word)
		if used > indent && used+1+n > limit && (!breakLong || n <= limit-indent) {
			end()
		}
		if used > indent && used < limit {
			line += " "
			used++
		}
		if breakLong && used+n > limit {
			runes := []rune(word)
			for used+len(runes) > limit {
				take := max(0, limit-used)
				line += string(runes[:take])
				runes = runes[take:]
				end()
			}
			word = string(runes)
			n = len(runes)
		}
		line += word
		used += n
	}
	if used > indent || len(lines) == 0 {
		end()
	}
	return lines
}

func (p *printer) paragraph(text, style string) {
	for _, line := range wrap(text, "  ", "  ", width, true) {
		p.add(p.style(line, style))
	}
}

func (p *printer) row(label, text string) {
	p.add(wrap(text, fmt.Sprintf("  %-10s ", label), spaces(13), width, true)...)
}

func (p *printer) items(label string, items []string) {
	if len(items) == 1 {
		p.row(label, items[0])
		return
	}
	for _, item := range items {
		p.add(wrap(item, fmt.Sprintf("  %-10s - ", label), spaces(15), width, true)...)
		label = ""
	}
}

func (p *printer) bullet(mark, text, style, indent string) {
	lines := wrap(text, indent+mark+" ", indent+"  ", width, true)
	lines[0] = strings.Replace(lines[0], mark, p.style(mark, style+";"+bold), 1)
	p.add(lines...)
}

func confidenceColor(v *detect.Visit) string {
	if v.Verdict == detect.Possible {
		return cyan
	}
	if v.Confidence == "high" {
		return red
	}
	return yellow
}

// exploitLabel names a known exploit with its request counts, such as
// "NemesIIS exploit attempt · CVE-2026-142748 (3 requests, 1 likely success)".
func exploitLabel(x triage.Exploit) string {
	counts := plural(x.Requests, "request")
	if x.LikelySuccess > 0 {
		counts += ", " + strconv.Itoa(x.LikelySuccess) + " likely success"
	}
	if x.PossibleSuccess > 0 {
		counts += ", " + strconv.Itoa(x.PossibleSuccess) + " possible success"
	}
	if x.Rejected > 0 {
		counts += ", " + strconv.Itoa(x.Rejected) + " rejected by an updated server"
	}
	return x.Label() + " (" + counts + ")"
}

// quoteAll quotes attacker-supplied values so that spaces and separators stay
// visible.
func quoteAll(values []string) string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = strconv.Quote(v)
	}
	return strings.Join(out, ", ")
}

func attackLabel(a detect.Attribution) string {
	switch a.Association {
	case detect.SuspectedARTEX:
		return "Suspected ARTEX attack"
	case detect.SuspectedAgent:
		if a.Framework != "" {
			return "Suspected AI-agent attack · " + a.Framework
		}
		return "Suspected AI-agent attack"
	}
	return ""
}

func level(v *detect.Visit) string {
	if v.Level == frameworks.Confirmed {
		return v.Framework + " label"
	}
	if v.Level == "" {
		return "unknown"
	}
	return "inferred " + v.Framework
}

func addUnique(names []string, name string) []string {
	for _, s := range names {
		if s == name {
			return names
		}
	}
	return append(names, name)
}

func framework(v *detect.Visit) string {
	if len(v.Evidence) == 0 {
		return unknown
	}
	var signs []string
	for _, ev := range v.Evidence {
		s := ev.Plain
		if s == "" {
			s, _, _ = strings.Cut(ev.What, ": ")
		}
		signs = addUnique(signs, s)
	}
	if len(signs) > 2 {
		signs = append(signs[:2], plural(len(signs)-2, "more sign"))
	}
	return level(v) + ": " + series(signs)
}
