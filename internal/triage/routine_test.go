package triage

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRoutineExplanationsRequireTheEntireVisit(t *testing.T) {
	for _, tt := range []struct {
		check, reason  string
		count          int
		normal, change func(int, *row, *signal)
	}{
		{"BIG-RESPONSE", "software package", 1, func(i int, r *row, o *signal) { r.Path = "/releases/installer.dmg"; r.Size = 142000000 },
			func(i int, r *row, o *signal) { r.Path = "/downloads/records.csv" }},
		{"UA-ROTATION", "shared address", 11, func(i int, r *row, o *signal) { r.Path = "/home"; r.Agent = "Browser " + strconv.Itoa(i) },
			func(i int, r *row, o *signal) { r.Status = 404 }},
		{"JS-HARVEST", "static JavaScript", 35, func(i int, r *row, o *signal) { r.Path = fmt.Sprintf("/static/js/part-%d.js", i) },
			func(i int, r *row, o *signal) { r.Path = "/api/third-party.js" }},
		{"EXFIL-VOLUME", "scheduled job", 5, func(i int, r *row, o *signal) {
			r.Time = base.Add(time.Minute * time.Duration(i))
			r.Size = 24000000
			r.Path = fmt.Sprintf("/media/snap-%d.tgz", i)
			o.ClientType = "other"
		},
			func(i int, r *row, o *signal) { r.Time = r.Time.Add(3 * time.Second) }},
		{"AUTH-FAIL", "service polling", 12, func(i int, r *row, o *signal) { r.Path = "/api/check"; r.Status = 401; o.ClientType = "other" },
			func(i int, r *row, o *signal) { r.User = "someone-else" }},
	} {
		t.Run(tt.check, func(t *testing.T) {
			for _, mode := range []string{"routine", "change", "unrelated", "agent", "forwarded", "query"} {
				result := exercise(tt.count, func(i int, r *row, o *signal) {
					r.Agent = "SameClient"
					o.ClientType = "browser"
					tt.normal(i, r, o)
					if i == tt.count-1 {
						switch mode {
						case "change":
							tt.change(i, r, o)
						case "unrelated":
							o.Kinds = []string{"sensitive-file"}
						case "agent":
							o.ClientType = "attack-tool"
						case "forwarded":
							r.Forwarded = "192.0.2.4"
						case "query":
							r.Query = "test=1"
						}
					}
				})
				if len(result.Incidents) != 1 || priority(find(result, tt.check).Priority) < priority(medium) {
					t.Fatal(mode, "lost evidence")
				}
				item := result.Incidents[0]
				if mode == "routine" {
					if item.Severity != low || !strings.Contains(item.SeverityReason, tt.reason) || item.Priority != low || !strings.Contains(item.PriorityReason, tt.reason) {
						t.Errorf("unexpected reason %s %s", item.Priority, item.PriorityReason)
					}
				} else if item.Severity == low || strings.Contains(item.SeverityReason, tt.reason) || strings.Contains(item.PriorityReason, tt.reason) {
					t.Errorf("%s incorrectly discounted", mode)
				}
			}
		})
	}
}

func TestNoDiscountForHighRateOrMissingEvidence(t *testing.T) {
	for _, count := range []int{300, 1025} {
		r := exercise(count, func(i int, r *row, o *signal) {
			o.ClientType = "browser"
			r.Agent = "Test"
			r.Path = fmt.Sprintf("/assets/bundle-%d.js", i)
			if count == 300 {
				r.Time = base.Add(time.Duration(i) * time.Millisecond)
			}
		})
		if len(r.Incidents) != 1 || r.Incidents[0].Severity == low || (count > 1024) != (len(r.Limits) > 0) {
			t.Fatal(count, r.Limits)
		}
	}
}

func TestAddressSnapshotInclusiveUTCAndOverrides(t *testing.T) {
	if len(historical.entries) != 173 || snapshotEnd.Format(time.DateOnly) != "2026-12-14" {
		t.Fatal("review the offline snapshot and provenance before changing its scope")
	}
	for p, entry := range historical.entries {
		ip := p.Addr().String()
		var nilWatch *Watch
		if !p.IsSingleIP() || entry.end.IsZero() || entry.start.IsZero() || nilWatch.historicalMatch(ip, entry.start.Add(-1)) || !nilWatch.historicalMatch(ip, entry.start) ||
			!nilWatch.historicalMatch(ip, entry.end.Add(-1)) || nilWatch.historicalMatch(ip, entry.end) {
			t.Fatal("date attribution mismatch")
		}
		for _, override := range []string{ip + " revoked", p.Masked().String() + " revoked", ip + " 2020-01-01 2020-01-02", netip.PrefixFrom(p.Addr(), p.Bits()-1).Masked().String() + " revoked"} {
			w, err := ReadWatch(strings.NewReader(override))
			if err != nil || w.historicalMatch(ip, entry.start) {
				t.Fatal("local override lost")
			}
		}
	}
}

func TestIndicatorCSV(t *testing.T) {
	const header = "indicator,kind,confidence,source,context,valid_from,valid_until,framework,revoked\n"
	const sample = "192.0.2.17,ip,high,\"one, two\",sample,2026-12-04,2026-12-05,,false\n"
	const net = "2001:db8::/48,network,medium,source,,2026-12-01,,,0\n"
	const revoke = "192.0.2.17,ip,,,,,,,true\n"
	for _, lines := range []string{sample + net, sample + revoke + net, revoke + sample + net} {
		w, err := ReadIndicators(strings.NewReader("\ufeff" + header + lines))
		if err != nil || w.match("2001:db8::9", base) != low || w.match("192.0.2.17", base.AddDate(0, 0, 1)) != "" ||
			(w.match("192.0.2.17", base) == high) != (!strings.Contains(lines, "true")) {
			t.Fatal("indicator validity", err)
		}
	}
	for _, s := range []string{header + sample + sample, header + strings.Replace(sample, "ip", "network", 1), header + strings.Replace(sample, "2026-12-04", "", 1),
		header + strings.Replace(sample, "false", "maybe", 1), header + sample + "oops", strings.Replace(header, "valid_until", "valid_from", 1), header + strings.Replace(net, "::/48", "::1/48", 1)} {
		if _, err := ReadIndicators(strings.NewReader(s)); err == nil || strings.Contains(err.Error(), "192.0.2.") {
			t.Fatal("malformed CSV or unsafe diagnostic")
		}
	}
	if _, err := ReadWatch(strings.NewReader(header + sample)); err == nil {
		t.Fatal("threat feed accepted as allow list")
	}
}

func TestPathCacheEvictionAndCase(t *testing.T) {
	a := New(NewBaseline(), Options{})
	for _, path := range []string{"/Swagger/index.html", "/docs/app.js", "/API/10", strings.Repeat("x", 600)} {
		before := a.describe(path)
		if before.key != id(path) || before.lower != strings.ToLower(path) || before.recon != strings.Contains(path, "Swagger") {
			t.Fatal("wrong path facts")
		}
		for i := 0; i < 4100; i++ {
			a.describe("/route/" + strconv.Itoa(i))
		}
		if len(a.pathInfo) > 4096 || *before != *a.describe(path) {
			t.Fatal("path facts changed on eviction")
		}
	}
}
