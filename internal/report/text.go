package report

import (
	"cmp"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/lucidbit/argus-scan/internal/detect"
	"github.com/lucidbit/argus-scan/internal/logs"
	"github.com/lucidbit/argus-scan/internal/safe"
	"github.com/lucidbit/argus-scan/internal/scan"
)

var strokes = regexp.MustCompile(`█+|░+|#+|:+`)

func commonFolder(paths []string) string {
	if slices.Contains(paths, "-") {
		return ""
	}
	folder := filepath.Dir(paths[0])
	for _, path := range paths[1:] {
		for {
			rel, err := filepath.Rel(folder, path)
			if err != nil {
				return ""
			}
			if rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				break
			}
			parent := filepath.Dir(folder)
			if parent == folder {
				return ""
			}
			folder = parent
		}
	}
	if folder == "." {
		return ""
	}
	return folder
}

// Header is written before blocking on stdin for interactive text scans.
func Header(w io.Writer, paths []string, plain, color, ascii bool) error {
	p := printer{color: color && !plain}
	if plain {
		p.add("Argus " + Version)
	} else {
		widest := 0
		for _, line := range banner {
			widest = max(widest, length(line))
			if ascii {
				line = strings.NewReplacer("█", "#", "░", ":").Replace(line)
			}
			line = strokes.ReplaceAllStringFunc(line, func(s string) string {
				if strings.HasPrefix(s, "█") || strings.HasPrefix(s, "#") {
					return p.style(s, "96;1")
				}
				return p.style(s, "96;2")
			})
			p.add("  " + line)
		}
		tag, version := "investigates web access logs offline", "version "+Version
		p.add("", "  "+p.style(tag, bold)+spaces(max(2, widest-len(tag)-len(version)))+p.style(version, dim), "")
	}
	names := slices.Clone(paths)
	if len(paths) > 3 {
		if folder := commonFolder(paths); folder != "" {
			names = []string{safe.Count(len(paths)) + " logs in " + folder}
		} else {
			names = append(names[:2], "and "+safe.Count(len(paths)-2)+" more")
		}
	}
	label := "Logs"
	for _, name := range names {
		if name == "-" {
			name = "standard input"
		}
		p.add(fmt.Sprintf("  %-10s %s", label, safe.Text(name)))
		label = ""
	}
	_, err := io.WriteString(w, p.String())
	return err
}

const exposureNote = "HTTP status and byte counts cannot establish login success, response contents or data loss."
const guide = "An agent assessment combines request patterns, client markers or timing. Human testers, shared addresses and automated scripts can produce similar signals. A framework label can be spoofed. "

// The narrative follows addresses in input order, then each address's
// visits by time. The JSON and overview retain their own investigation order.
func narrativeOrder(a, b *detect.Visit) int {
	if d := cmp.Compare(a.AddressOrder, b.AddressOrder); d != 0 {
		return d
	}
	return a.First.Compare(b.First)
}

func (p *printer) inputWarnings(s *logs.Stats) {
	if len(s.Unread) > 0 {
		var names []string
		for _, path := range s.Unread {
			names = append(names, filepath.Join(filepath.Base(filepath.Dir(path)), filepath.Base(path)))
		}
		p.add("")
		p.paragraph("Skipped "+plural(len(names), "file")+" without supported records: "+some(names, 4)+".", "")
	}
	if len(s.Errors) > 0 {
		p.add("", "  Could not read:")
		var paths []string
		for path := range s.Errors {
			paths = append(paths, path)
		}
		slices.Sort(paths)
		for _, path := range paths {
			p.add("    " + path + ": " + s.Errors[path])
		}
	}
}

func Findings(w io.Writer, r *scan.Result, color, details bool) error {
	p := printer{color: color}
	p.add("")
	s := r.Stats
	scanned := plural(s.LogFiles(), "log file") + ": " + plural(s.Requests, "request") + " from " + plural(r.Addresses, "IP address")
	if s.Lines > s.Requests {
		scanned += " (" + plural(s.Lines, "line") + " read)"
	}
	p.row("Scanned", scanned)
	p.triage(r, details)
	var shown, labels []*detect.Visit
	agents := 0
	for _, v := range r.Flagged {
		if v.Verdict == detect.Label {
			labels = append(labels, v)
			continue
		}
		if v.Verdict == detect.Agent {
			agents++
		}
		shown = append(shown, v)
	}
	if s.Requests == 0 {
		if r.Hunt == nil {
			p.row("Found", "no supported records. Try Common, Combined, IIS W3C, JSON or AWS ALB logs with client addresses.")
		}
	} else if r.ExperimentalAI {
		p.heading("Experimental AI assessment")
		p.paragraph("Attack attribution and confidence are estimates. Shared addresses and ordinary scripts can produce similar patterns.", dim)
		start := len(p.lines)
		summary := slices.Clone(shown)
		slices.SortStableFunc(summary[:agents], narrativeOrder)
		slices.SortStableFunc(summary[agents:], narrativeOrder)
		p.answers(summary, agents)
		if r.Segments > 0 && len(shown) > 0 {
			p.paragraph("The agent assessment counts segments of busy visits separately.", dim)
		}
		for i := start; i < len(p.lines); i++ {
			p.lines[i] = p.style(p.lines[i], bold)
		}
	}
	if len(shown) > 0 {
		slices.SortStableFunc(shown, priority)
		if r.Top > 0 && len(shown) > r.Top {
			p.row("Showing", fmt.Sprintf("%d of %d agent assessments. Use --top or --json for more.", r.Top, len(shown)))
			shown = shown[:r.Top]
		}
		p.overview(shown)
		if details {
			for i, v := range shown {
				p.block(i+1, v)
			}
		}
	}
	if r.ExperimentalAI && (r.OtherVisits > 0 || len(labels) > 0) {
		p.add("", p.style(strings.Repeat("-", width), dim))
	}
	if r.ExperimentalAI && r.OtherVisits > 0 {
		text := "Below the agent threshold: " + plural(r.OtherRequests, "request") + " from " + plural(r.OtherAddresses, "IP address") + "."
		if r.WithAttacks > 0 {
			text += " " + safe.Count(r.WithAttacks) + " addresses sent requests matching an attack pattern."
		}
		p.paragraph(text, "")
	}
	slices.SortStableFunc(labels, narrativeOrder)
	if r.Top > 0 && len(labels) > r.Top {
		p.row("Labels", fmt.Sprintf("Showing %d of %d. See --json for all retained labels.", r.Top, len(labels)))
		labels = labels[:r.Top]
	}
	for _, v := range labels {
		if v.AttackRequests > 0 {
			note := v.IP + " named itself " + v.Framework + " and sent " + plural(v.AttackRequests, "matching request")
			if v.AttackRequests != v.Requests {
				note += " out of " + plural(v.Requests, "request")
			}
			p.paragraph(note+" ("+period(v.First, v.Last)+"). The visit did not meet the AI-agent threshold.", "")
			continue
		}
		p.paragraph(v.IP+" named itself "+v.Framework+" with no matching requests. "+plural(v.Requests, "request")+", "+period(v.First, v.Last)+".", "")
	}
	if len(r.Hinted) > 0 && details {
		p.heading("Clues on addresses not flagged (not proof on their own)")
		hints := r.Hinted
		if r.Top > 0 && len(hints) > r.Top {
			p.row("Clues", fmt.Sprintf("Showing %d of %d. See --json for all retained clues.", r.Top, len(hints)))
			hints = hints[:r.Top]
		}
		for _, v := range hints {
			p.add("    " + v.IP + " (" + plural(v.Requests, "request") + ", " + plural(v.AttackRequests, "matching request") + ")")
			p.clues(v.Hints, "      ")
		}
	}
	p.inputWarnings(&s)
	if len(shown) > 0 && details {
		p.add("", p.style(strings.Repeat("-", width), dim))
		p.paragraph(guide+exposureNote, dim)
	} else if len(shown)+len(r.Hinted) > 0 {
		p.add("")
		p.paragraph(exposureNote+" Run with --details for the reasons, the requests and other leads.", dim)
	}
	_, err := io.WriteString(w, p.String())
	return err
}
