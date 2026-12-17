package detect

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lucidbit/argus-scan/internal/frameworks"
)

const (
	curl     = "curl/8.5.0"
	browser  = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
	headless = "Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/120.0"
	nikto    = "Mozilla/5.00 (Nikto/2.1.5)"
	goAgent  = "Go-http-client/1.1"
)

var varied = []string{"/search?q=%27%20OR%201%3D1--", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", "/search?q=%22%20OR%20%22a%22%3D%22a", "/search?q=%3Csvg%20onload%3Dalert(1)%3E"}

func testEngine(t *testing.T) *Engine {
	t.Helper()
	c, err := frameworks.Load()
	if err != nil {
		t.Fatal(err)
	}
	return New(c)
}

func hit(uri, agent string, sec int) Request {
	path, query, _ := strings.Cut(uri, "?")
	return Request{IP: "192.0.2.1", Time: time.Date(2026, 11, 20, 10, 0, sec, 0, time.UTC), Method: "GET", Path: path, Query: query, Agent: agent, Status: 200, Size: 1}
}

func steps(uris []string, agent, referer string) []Request {
	var reqs []Request
	sec := 0
	for i, gap := range []int{0, 5, 30, 12, 40, 8, 25, 60, 9} {
		sec += gap
		next := hit("/static/app.css", agent, sec+1)
		next.Referer = referer
		reqs = append(reqs, hit(uris[i%len(uris)], agent, sec), next)
	}
	return reqs
}

func assess(e *Engine, reqs []Request) *Visit {
	slices.SortStableFunc(reqs, func(a, b Request) int { return a.Time.Compare(b.Time) })
	v, _ := e.Assess(reqs)
	return v
}

func TestClientKinds(t *testing.T) {
	for ua, want := range map[string]Client{
		curl: {"curl", "script"}, browser: {"browser", "browser"}, headless: {"headless-chrome", "headless"}, nikto: {"nikto", "attack-tool"},
		"Mozilla/5.0": {"bare-mozilla", "script"}, "norma/0.4": {"norma", "ai-agent"}, "sqlmap/1.7.2": {"sqlmap", "attack-tool"},
		"-": {"empty", "empty"}, "Artex-Sync/1.0": {"artex-sync", "other"}, "1688": {"other", "other"}, "-4151) ORDER BY 1-- qeCk": {"other", "other"},
	} {
		if got := Classify(ua); got != want {
			t.Errorf("%s got %+v want %+v", ua, got, want)
		}
	}
}

func TestMinuteTimestampsDoNotImplyBursts(t *testing.T) {
	e := testEngine(t)
	reqs := steps([]string{"/login", "/reset-password"}, curl, "-")
	for i := range reqs {
		reqs[i].Method = "POST"
		reqs[i].Time = reqs[i].Time.Truncate(time.Minute)
		reqs[i].Precision = "minute"
	}
	v := assess(e, reqs)
	if v.AttackRequests == 0 || v.Timing != (Timing{}) {
		t.Fatalf("unexpected timing from rounded timestamps: %+v", v.Timing)
	}
}

func TestRhythm(t *testing.T) {
	for _, tc := range []struct {
		name   string
		gaps   []int
		bursts int
		loop   bool
	}{
		{"variable", []int{0, 1, 12, 0, 1, 35, 1, 8, 0, 60, 1, 22, 0, 5}, 7, true},
		{"fixed", []int{1, 10, 1, 10, 1, 10, 1, 10, 1}, 5, false},
		{"boundary", []int{0, 1, 2, 1, 0}, 1, false},
		{"single", []int{10, 30, 5}, 4, false},
		{"long", []int{600, 900, 1200, 700, 1500, 800}, 7, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sec := 0
			var events []*event
			for _, gap := range append([]int{0}, tc.gaps...) {
				sec += gap
				r := hit("/", curl, sec)
				events = append(events, &event{Request: &r})
			}
			timing, _ := rhythm(events)
			if timing.Bursts != tc.bursts || timing.Loop != tc.loop {
				t.Errorf("%+v", timing)
			}
		})
	}
	if got, _ := rhythm(nil); got != (Timing{}) {
		t.Error(got)
	}
}

func TestVisitControls(t *testing.T) {
	e := testEngine(t)
	for _, tc := range []struct {
		name, ua, referer string
		uris              []string
		agent, posing     bool
	}{
		{"script", curl, "-", varied, true, false},
		{"browser", browser, "http://site.example/", varied, false, false},
		{"borrowed browser", browser, "-", varied, true, true},
		{"headless", headless, "http://site.example/", varied, false, false},
		{"scanner", nikto, "-", varied, false, false},
		{"one kind", curl, "-", []string{varied[0], varied[2]}, false, false},
		{"fixed list", curl, "-", []string{"/.env", "/.git/config", varied[0], "/../../../../etc/passwd"}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := assess(e, steps(tc.uris, tc.ua, tc.referer))
			if (v.Verdict == Agent) != tc.agent || (len(v.Posing) > 0) != tc.posing {
				t.Errorf("verdict %s posing %v", v.Verdict, v.Posing)
			}
			if tc.agent && (v.Variation != (Variation{"/search", 4}) || !strings.Contains(strings.Join(v.Reasons, " "), "4 different matching requests to /search")) {
				t.Error(v.Reasons)
			}
		})
	}
	for _, path := range []string{"/nonexistent-zq81x", "/does-not-exist", "/404_check", "/abc/this_should_not_exist.html"} {
		if !notFoundProbe.MatchString(path) {
			t.Errorf("missed %s", path)
		}
	}
	for _, path := range []string{"/", "/existing/page", "/products/404"} {
		if notFoundProbe.MatchString(path) {
			t.Errorf("unexpected %s", path)
		}
	}
	if endpoint("/users/123") != "/users/{n}" {
		t.Error("numeric segment not normalized")
	}
}

func TestAccountFunctions(t *testing.T) {
	e := testEngine(t)
	for _, status := range []int{401, 404, 405, 501} {
		reqs := steps([]string{"/.env", "/.git/config"}, curl, "-")
		for i := 1; i < len(reqs); i += 2 {
			reqs[i].Path = []string{"/api/auth/login", "/api/auth/reset-password"}[(i/2)%2]
			reqs[i].Method, reqs[i].Status = "POST", status
		}
		v := assess(e, reqs)
		if (v.Verdict == Agent) != (status == 401) || (v.Kinds["account-abuse"] == 9) != (status == 401) {
			t.Errorf("%d got %s %v", status, v.Verdict, v.Kinds)
		}
	}
	var reqs []Request
	for i, path := range []string{"/wp-login.php", "//wp-login.php", "/blog/wp-login.php", "/axis2-admin/login", "/user/sign-in"} {
		r := hit(path, curl, i)
		r.Method = "POST"
		reqs = append(reqs, r)
	}
	if n := assess(e, reqs).AttackRequests; n != 0 {
		t.Errorf("counted aliases of one function %d", n)
	}
	reqs[4].Path = "/api/coupon/apply"
	if n := assess(e, reqs).Kinds["account-abuse"]; n != 5 {
		t.Errorf("got %d", n)
	}
}

func TestShortAndSteadyVisits(t *testing.T) {
	e := testEngine(t)
	for _, perStep := range []int{1, 3} {
		var reqs []Request
		for i, sec := range []int{0, 10, 35, 75} {
			for j := 0; j < perStep; j++ {
				reqs = append(reqs, hit(varied[(i+j)%4], curl, sec))
			}
			reqs = append(reqs, hit("/", curl, sec+1))
		}
		v := assess(e, reqs)
		if !v.Timing.Loop || (v.Verdict == Agent) != (perStep == 3) {
			t.Errorf("%d %+v", perStep, v.Timing)
		}
	}
	for _, tc := range []struct {
		count        int
		fixed, agent bool
	}{{41, false, true}, {41, true, false}, {11, false, false}, {7001, false, false}} {
		sec := 0
		var reqs []Request
		for i := 0; i < tc.count; i++ {
			uri := []string{varied[0], varied[1], "/search?q=../../../../etc/passwd"}[i%3]
			reqs = append(reqs, hit(fmt.Sprintf("%s&n=%d", uri, i%30), curl, sec))
			if tc.fixed {
				sec += 10
			} else {
				sec += []int{6, 9, 14, 7, 22, 11, 8, 30, 12, 10}[i%10]
			}
		}
		v := assess(e, reqs)
		if (v.Verdict == Agent) != tc.agent || v.Timing.Multi != 0 {
			t.Errorf("%+v got %s", tc, v.Verdict)
		}
		if tc.agent && (v.Confidence != "medium" || !strings.Contains(v.Reasons[0], "100% contained a single request")) {
			t.Error(v.Reasons)
		}
	}
}

func TestScannerIsolation(t *testing.T) {
	e := testEngine(t)
	reqs := steps(varied, nikto, "-")
	for _, r := range slices.Clone(reqs) {
		r.Agent = "-"
		reqs = append(reqs, r)
	}
	v := assess(e, reqs)
	if v.Timing.Bursts != 0 || v.Verdict != "" {
		t.Errorf("borrowed scanner rhythm %v", v.Timing)
	}
	reqs = steps(varied, curl, "-")
	for i := 0; i < 40; i++ {
		reqs = append(reqs, hit("/ordinary", nikto, 50))
	}
	if v := assess(e, reqs); v.Verdict != Agent || v.Timing.Bursts != 9 {
		t.Error(v.Reasons)
	}
}

func TestScannerAndSecondClient(t *testing.T) {
	e := testEngine(t)
	const scanner = "Fuzz Faster U Fool v2.1.0-dev"
	for _, tc := range []struct {
		count    int
		times    []int
		possible bool
	}{
		{300, []int{10, 25, 45}, true}, {100, []int{10, 25, 45}, false}, {300, []int{10, 11, 12}, false}, {300, []int{70, 85, 105}, false},
	} {
		reqs := []Request{hit("/admin", scanner, 5)}
		for i := 0; i < tc.count; i++ {
			r := hit(fmt.Sprintf("/w%d", i), scanner, i*60/tc.count)
			r.Status = 404
			reqs = append(reqs, r)
		}
		for i, sec := range tc.times {
			reqs = append(reqs, hit("/download?file="+strings.Repeat("../", i+2)+"etc/passwd", curl, sec), hit("/download?file="+strings.Repeat("..%2f", i+2)+"etc/hosts", curl, sec+1))
		}
		reqs = append(reqs, hit("/.env", curl, tc.times[0]), hit("/admin", curl, tc.times[0]+1))
		v := assess(e, reqs)
		if (v.Verdict == Possible) != tc.possible || v.Verdict == Agent {
			t.Errorf("%+v got %s", tc, v.Verdict)
		}
		if tc.possible {
			if v.Confidence != "low" || len(v.Examples) == 0 || v.Examples[0].Agent != curl || v.Exposure.Found {
				t.Errorf("%+v", v)
			}
			for _, fragment := range []string{"301 requests", "7 matching requests of 2 kinds", "3 steps, 14 s and 19 s apart", "just found (/admin)"} {
				if !strings.Contains(strings.Join(v.Reasons, " "), fragment) {
					t.Errorf("missing %s in %v", fragment, v.Reasons)
				}
			}
		}
	}
}
