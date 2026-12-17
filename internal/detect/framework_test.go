package detect

import (
	"slices"
	"strings"
	"testing"

	"github.com/lucidbit/argus-scan/internal/frameworks"
)

func TestAssociationThreshold(t *testing.T) {
	e := testEngine(t)
	for _, tc := range []struct {
		ua                   string
		count                int
		verdict, name, level string
	}{
		{"ARTEX-Assessment/1.0", 0, Label, "ARTEX", frameworks.Confirmed},
		{"ARTEX-Assessment/1.0", 3, Agent, "ARTEX", frameworks.Confirmed},
		{"norma/0.4", 2, "", "", ""},
		{"artex-check/2.0", 3, "", "", ""},
		{"norma/0.4", 3, Agent, "ARTEX", frameworks.Likely},
		{"pentest-ai/1.6.2 (compatible)", 3, Agent, "pentest-ai", frameworks.Likely},
		{"RAPTOR Security Scanner (Authorized Testing)", 3, Agent, "RAPTOR", frameworks.Likely},
	} {
		reqs := []Request{hit("/", tc.ua, 0)}
		for i := 0; i < tc.count; i++ {
			reqs = append(reqs, hit("/.env", tc.ua, i))
		}
		v := assess(e, reqs)
		if v.Verdict != tc.verdict || v.Framework != tc.name || v.Level != tc.level {
			t.Errorf("%+v got %s %s %s", tc, v.Verdict, v.Framework, v.Level)
		}
		if tc.verdict == "" && (len(v.Hints) != 1 || v.Hints[0].Level != frameworks.Hint) {
			t.Error(v.Hints)
		}
		if tc.verdict == Agent && (v.Confidence != "high" || v.Timing.Loop || len(v.Evidence[0].Examples) != 3) {
			t.Errorf("unexpected timing or evidence for %s", tc.ua)
		}
	}
}

func TestProbeShape(t *testing.T) {
	e := testEngine(t)
	start := hit("/", goAgent, 0)
	hop := hit("/login", goAgent, 1)
	hop.Referer = "http://site.example/?token=abcdefgh12345678"
	a, b := hit("/login", goAgent, 1), hit("/signup", goAgent, 2)
	a.Method, b.Method = "HEAD", "HEAD"
	monitor := []Request{start, hop}
	for i := 1; i < 5; i++ {
		monitor = append(monitor, hit("/", goAgent, i*60))
	}
	for _, tc := range []struct {
		reqs     []Request
		examples int
	}{
		{[]Request{start, hop}, 2}, {[]Request{start, a, b}, 3}, {[]Request{start, b, a}, 0},
		{[]Request{start}, 0}, {[]Request{hit("/", curl, 0), hop}, 0}, {monitor, 0},
	} {
		_, p := e.Assess(tc.reqs)
		if tc.examples == 0 {
			if p != nil {
				t.Errorf("unexpected probe %v", p)
			}
			continue
		}
		if p == nil || len(p.examples) != tc.examples || strings.Contains(p.description, "abcdefgh12345678") {
			t.Errorf("bad probe %+v", p)
		}
	}
}

func TestLinkWindowsAndScope(t *testing.T) {
	e := testEngine(t)
	start, hop := hit("/", goAgent, 0), hit("/login", goAgent, 0)
	start.IP, hop.IP, hop.Referer = "10.0.0.1", "10.0.0.1", "http://site.example/"
	_, p := e.Assess([]Request{start, hop})
	if p == nil {
		t.Fatal("no probe")
	}
	for _, tc := range []struct {
		gap          int
		private      bool
		links, hints int
	}{
		{4, true, 0, 0}, {5, true, 0, 1}, {300, true, 0, 1}, {301, true, 0, 0}, {30, false, 0, 1},
	} {
		v := &Visit{IP: "10.0.0.2", Private: tc.private, First: hit("/", curl, tc.gap).Time, Verdict: Agent}
		Link([]*Visit{v}, []*Probe{p})
		if len(v.Linked) != tc.links || len(v.Hints) != tc.hints {
			t.Errorf("%+v got %v %v", tc, v.Linked, v.Hints)
		}
	}
}

func TestEnrichNeedsCorroboration(t *testing.T) {
	e := testEngine(t)
	original := []Request{hit("/a", curl, 0), hit("/b", curl, 1), hit("/a", goAgent, 10), hit("/b", goAgent, 10), hit("/c", goAgent, 10)}
	original[2].Status = 301
	for _, name := range []string{"valid", "too few", "followed", "repeated", "spread", "post", "unseen"} {
		t.Run(name, func(t *testing.T) {
			reqs := slices.Clone(original)
			switch name {
			case "too few":
				reqs = reqs[:4]
			case "followed":
				reqs[4].Referer = "http://site.example/"
			case "repeated":
				reqs[4].Path = "/a"
			case "spread":
				reqs[4].Time = hit("/", curl, 25).Time
			case "post":
				reqs[4].Method = "POST"
			case "unseen":
				reqs = reqs[1:]
			}
			events, _ := e.annotate(reqs, true)
			v := &Visit{}
			v.addProbes(nil, events)
			if (len(v.Evidence) == 1) != (name == "valid") {
				t.Error(v.Evidence)
			}
			if name == "valid" && (v.Framework != "ARTEX" || !strings.Contains(v.Evidence[0].What, "1 redirect not followed")) {
				t.Error(v.Evidence)
			}
		})
	}
}
