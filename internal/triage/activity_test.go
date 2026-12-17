package triage

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lucidbit/argus-scan/internal/detect"
	"github.com/lucidbit/argus-scan/internal/logs"
)

type row = logs.Request
type signal = detect.Observation

var base = time.Date(2026, 12, 5, 7, 59, 55, 0, time.UTC)

func request(i int) row {
	return row{IP: "192.0.2.1", Method: "GET", Path: fmt.Sprintf("/page/%d", i), Status: 200, Size: int64(2500 + i), File: "test.log", Line: i + 1, InputOrder: i + 1, Time: base.Add(time.Duration(i) * time.Second)}
}
func exercise(n int, modify func(int, *row, *signal)) Report {
	b := NewBaseline()
	items := make([]row, n)
	signals := make([]signal, n)
	for i := range items {
		items[i] = request(i)
		modify(i, &items[i], &signals[i])
		b.Observe(items[i])
	}
	a := New(b, Options{})
	// Deliberately change batch at every request.
	for i := range items {
		b.Classify(&items[i])
		a.Add(items[i:i+1], signals[i:i+1])
	}
	return a.Report()
}
func find(r Report, id string) Check {
	for _, item := range r.Incidents {
		for _, c := range item.Checks {
			if c.ID == id {
				return c
			}
		}
	}
	return Check{}
}

func TestAccountFunctionsRequireRepeatedRefusals(t *testing.T) {
	for _, count := range []int{0, 2, 3} {
		report := exercise(5, func(i int, r *row, o *signal) {
			r.Method = "POST"
			o.Account = []string{"log in", "password reset"}[i%2]
			if i < count {
				r.Status = 403
			}
		})
		if (find(report, "ACCOUNT-ABUSE").ID != "") != (count == 3) {
			t.Fatalf("%d refusals, %+v", count, report)
		}
	}
}

func TestMinutePrecisionCannotEstablishShortIntervals(t *testing.T) {
	r := exercise(5, func(i int, r *row, o *signal) {
		r.Path = "/"
		r.Precision = "minute"
		r.Method = []string{"GET", "POST", "DELETE", "OPTIONS", "PUT"}[i]
		r.Time = base.Truncate(time.Minute)
	})
	if find(r, "METHOD-SWEEP").ID != "" || !slices.Contains(r.Limits, "sub-minute timing") {
		t.Fatalf("coarse method timing %+v", r)
	}
	r = exercise(10, func(i int, r *row, o *signal) {
		r.Precision = "minute"
		r.Status = 401
		r.Time = base.Truncate(time.Minute).Add(time.Duration(i) * time.Minute)
	})
	if find(r, "AUTH-FAIL").ID == "" || find(r, "SPRAY-RHYTHM").ID != "" {
		t.Fatalf("coarse refusal timing %+v", r)
	}
}

func TestThresholds(t *testing.T) {
	for _, tc := range []struct {
		id    string
		n     int
		level string
		set   func(int, *row, *signal)
	}{
		{"RECON-404", 20, low, func(i int, r *row, o *signal) { r.Status = 404 }},
		{"HIGH-RATE", 60, low, func(i int, r *row, o *signal) {}},
		{"UA-ROTATION", 10, medium, func(i int, r *row, o *signal) { r.Agent = strconv.Itoa(i) }},
		{"UA-FAMILIES", 3, medium, func(i int, r *row, o *signal) { o.ClientType = "script"; o.Family = strconv.Itoa(i) }},
		{"SCAN-BURST", 100, medium, func(i int, r *row, o *signal) {
			r.Time = base.Add(time.Duration(i) * time.Millisecond)
			if i%2 == 0 {
				r.Status = 404
			}
		}},
		{"REFUSED-SWEEP", 20, medium, func(i int, r *row, o *signal) { r.Status = 403 }},
		{"METHOD-SWEEP", 5, medium, func(i int, r *row, o *signal) {
			r.Path = "/"
			r.Method = []string{"GET", "POST", "DELETE", "OPTIONS", "PUT"}[i]
		}},
		{"XFF-ROTATION", 20, medium, func(i int, r *row, o *signal) { r.Forwarded = fmt.Sprintf("192.0.2.%d", i+1) }},
		{"AUTH-FAIL", 10, medium, func(i int, r *row, o *signal) { r.Status = 401 }},
		{"LOGIN-REPEAT", 20, medium, func(i int, r *row, o *signal) { r.Method, r.Path = "POST", "/login" }},
		{"LOGIN-CHANGE", 20, high, func(i int, r *row, o *signal) {
			r.Method, r.Path = "POST", "/login"
			if i == 19 {
				r.Status = 302
			}
		}},
		{"LOGIN-AFTER-FAIL", 4, high, func(i int, r *row, o *signal) {
			r.Method, r.Path = "POST", "/login"
			if i < 3 {
				r.Status = 401
			}
		}},
		{"SPRAY-RHYTHM", 10, medium, func(i int, r *row, o *signal) { r.Status = 401 }},
		{"ACCOUNT-ABUSE", 5, medium, func(i int, r *row, o *signal) {
			o.Account = []string{"log in", "password reset"}[i%2]
			r.Status = 403
		}},
		{"MULTI-STAGE", 12, high, func(i int, r *row, o *signal) {
			if i < 10 {
				r.Status = 404
			} else if i == 10 {
				o.Kinds = []string{"sqli"}
			} else {
				r.Method, r.Path = "POST", "/login"
			}
		}},
		{"ATTACKER-SIGNUP", 2, high, func(i int, r *row, o *signal) {
			if i == 0 {
				o.Kinds = []string{"sqli"}
			} else {
				o.Account = "sign up"
			}
		}},
		{"ACCOUNT-CONTEXT", 2, medium, func(i int, r *row, o *signal) {
			if i == 0 {
				o.Kinds = []string{"sqli"}
			} else {
				r.User = "test"
			}
		}},
		{"API-HARVEST", 500, medium, func(i int, r *row, o *signal) { r.Path = "/api/item-" + strconv.Itoa(i) }},
		{"SEQ-ENUM", 50, medium, func(i int, r *row, o *signal) { r.Path = "/api/orders/" + strconv.Itoa(i) }},
		{"PAGINATION-SCRAPE", 50, medium, func(i int, r *row, o *signal) { r.Path = "/list"; r.Query = "page=" + strconv.Itoa(i) }},
		{"BULK-DOWNLOAD", 200, medium, func(i int, r *row, o *signal) { r.Path += ".pdf" }},
		{"GIT-DUMP", 3, high, func(i int, r *row, o *signal) { r.Path = "/.git/" + strconv.Itoa(i) }},
		{"SECRET-HUNT", 5, high, func(i int, r *row, o *signal) { r.Query = "q=credential" + strconv.Itoa(i) }},
		{"JS-HARVEST", 30, medium, func(i int, r *row, o *signal) { r.Path += ".js" }},
		{"MASS-SEND", 20, high, func(i int, r *row, o *signal) { r.Method = "POST"; r.Path = "/notify" }},
		{"BIG-RESPONSE", 2, medium, func(i int, r *row, o *signal) { r.Size = 9999999 + int64(i) }},
		{"EXFIL-VOLUME", 10, medium, func(i int, r *row, o *signal) { r.Size = 10000000 }},
		{"LARGE-ANSWER", 4, high, func(i int, r *row, o *signal) {
			r.Path = "/"
			if i == 3 {
				r.Size = 1000000
			}
		}},
		{"ADAPTIVE-RETRY", 6, high, func(i int, r *row, o *signal) {
			r.Path = "/x/" + strconv.Itoa(i/2)
			if i%2 == 0 {
				r.Status = 400
			} else {
				r.Query = "v=2"
			}
		}},
		{"INTENT-IDS", 2, medium, func(i int, r *row, o *signal) { r.Path = fmt.Sprintf("/i%d", 8800+i) }},
		{"TESTING-MARKER", 2, medium, func(i int, r *row, o *signal) {
			if i == 0 {
				o.Marker = true
			} else {
				o.Kinds = []string{"ssrf"}
			}
		}},
		{"APP-RECON", 3, medium, func(i int, r *row, o *signal) { r.Path = "/swagger/" + strconv.Itoa(i) }},
		{"SHELL-SERIES", 3, high, func(i int, r *row, o *signal) { r.Path = fmt.Sprintf("/test%d.jsp", i) }},
		{"IIS2BLEED-SEQ", 2, high, func(i int, r *row, o *signal) {
			r.Point = "iis"
			if i == 0 {
				r.Path = "/file~1.txt"
			} else {
				r.Status = 206
			}
		}},
		{"ATTACKER-ONLY", 2, high, func(i int, r *row, o *signal) {
			if i == 1 {
				r.Path = "/uploads/test12.jsp"
			}
		}},
		{"AGENTIC-PATTERN", 15, high, func(i int, r *row, o *signal) {
			r.Path = "/a"
			r.Query = strconv.Itoa(i)
			o.Kinds = []string{[]string{"xss", "sqli", "ssrf"}[i%3]}
		}},
		{"SQLI-TIME", 2, high, func(i int, r *row, o *signal) {
			o.Kinds = []string{"sqli"}
			r.Query = "q=sleep(3)"
			r.DurationMS = 2999 + int64(i)
		}},
		{"RESPONSE-REVIEW", 3, critical, func(i int, r *row, o *signal) { r.Size = 5000000; o.Kinds = []string{"ssrf", "xss"} }},
	} {
		t.Run(tc.id, func(t *testing.T) {
			c := find(exercise(tc.n, tc.set), tc.id)
			if c.Priority != tc.level || c.Reason == "" || c.Evidence.Where == "" {
				t.Errorf("missing or wrong decision %+v", c)
			}
			if miss := find(exercise(tc.n-1, tc.set), tc.id); miss.ID != "" {
				t.Errorf("premature match %+v", miss)
			}
		})
	}
}

func TestResponsePrecedence(t *testing.T) {
	for _, tc := range []struct {
		status         int
		outcome, level string
	}{{-1, "unknown", medium}, {404, "not-found", low}, {302, "redirect", low}, {401, "denied", low}, {400, "rejected", low}, {500, "server-error", medium}, {200, "2xx", high}} {
		d := exercise(1, func(i int, r *row, o *signal) { r.Status = tc.status; o.Kinds = []string{"xss", "sqli"} })
		c := find(d, "REQUEST-XSS")
		if c.Evidence.Outcome != tc.outcome || c.Priority != tc.level || d.Incidents[0].Matched != 1 {
			t.Error(c)
		}
	}
	for _, echo := range []bool{false, true} {
		d := exercise(20, func(i int, r *row, o *signal) {
			r.Path = fmt.Sprintf("/dir%d/%d", i%5, i)
			r.Size = 15000000
			if echo {
				r.Size += int64(len(r.Path))
			}
			o.Kinds = []string{"sensitive-file"}
		})
		if d.CatchAll != 20 || d.Incidents[0].Bytes != 0 || find(d, "REQUEST-SENSITIVE-FILE").Priority != low || find(d, "EXFIL-VOLUME").ID != "" {
			t.Fatal(d)
		}
	}
}

func TestWatchDatesAndRevocation(t *testing.T) {
	w, err := ReadWatch(strings.NewReader("# local\n192.0.2.0/24\n192.0.2.1 2026-12-01 2026-12-05\n2001:db8::1\n2001:db8::1 revoked\n"))
	if err != nil || w.match("192.0.2.1", base) != high || w.match("192.0.2.1", base.AddDate(0, 0, 1)) != low || w.match("192.0.2.2", base) != low || w.match("2001:db8::1", base) != "" {
		t.Fatal(w, err)
	}
	for _, line := range []string{"bogus", "192.0.2.1/24", "192.0.2.3 a b", "192.0.2.3 2026-01-01 2025-01-01", "::1\n::1", "::1 hello"} {
		if _, err := ReadWatch(strings.NewReader(line)); err == nil {
			t.Error("unexpected watch entry")
		}
	}
}

func TestReviewCapKeepsBest(t *testing.T) {
	a := New(NewBaseline(), Options{})
	for i := 0; i < 520; i++ {
		r := request(i)
		if i < 519 {
			r.Status = 403
		}
		a.Add([]row{r}, []signal{{Kinds: []string{"sqli"}}})
		a.FinishVisit()
	}
	d := a.Report()
	if d.Total != 520 || d.Omitted != 20 || len(d.Incidents) != 500 || d.Incidents[0].Priority != medium || d.Incidents[0].Severity != high ||
		d.Severities[low] != 519 || d.Severities[high] != 1 || d.Priorities[medium] != 520 || !slices.IsSortedFunc(d.Incidents, rank) {
		t.Fatal("ranking or accounting")
	}
}

func TestDocumentationAssetsAreNotDiscovery(t *testing.T) {
	ordinary := []string{"/swagger/", "/swagger/ui.css", "/swagger/ui.js", "/swagger/favicon.png", "/swagger/ui.woff2"}
	check := func(paths []string) Check {
		result := exercise(len(paths), func(i int, r *row, o *signal) { r.Path = paths[i]; o.ClientType = "browser" })
		return find(result, "APP-RECON")
	}
	if check(ordinary).ID != "" {
		t.Error("ordinary documentation page counted as discovery")
	}
	if check(append(ordinary, "/openapi.json", "/static/application.js.map")).ID == "" {
		t.Error("metadata paths lost")
	}
}
