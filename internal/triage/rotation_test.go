package triage

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lucidbit/argus-scan/internal/detect"
)

// Input to the collector arrives sorted by address, not wall time.
func TestRotationAndNearMisses(t *testing.T) {
	for _, tc := range []struct {
		name, kind string
		n          int
		set        func(int, *row, *signal)
		miss       func(int, *row, *signal)
	}{
		{"task", "SHARED-INTENT", 2, func(i int, r *row, o *signal) {
			if i == 0 {
				r.Agent = "authorized security test i44819"
			} else {
				r.Path = "/case-%6944819.txt"
			}
			r.Time = base.Add(time.Duration(i) * 24 * time.Hour)
		}, func(i int, r *row, o *signal) {
			if i == 1 {
				r.Time = r.Time.Add(time.Microsecond)
			}
		}},
		{"script", "SHARED-SCRIPT", 2, func(i int, r *row, o *signal) { r.Path = "/uploads/t237.jsp" }, func(i int, r *row, o *signal) { r.Status = 404 }},
		{"probe", "SHARED-PROBE", 3, func(i int, r *row, o *signal) {
			o.Kinds = []string{"sqli"}
			r.Path = "/s"
			r.Query = "text=same-marker"
			r.Agent = "TestClient/0.1"
		}, func(i int, r *row, o *signal) { r.Agent += fmt.Sprint(i) }},
		{"numeric", "DISTRIBUTED-ENUM", 24, func(i int, r *row, o *signal) { r.Path = fmt.Sprintf("/api/orders/%d", 300+i) }, func(i int, r *row, o *signal) { r.Path = "/api/orders/300" }},
		{"login", "DISTRIBUTED-AUTH", 12, func(i int, r *row, o *signal) {
			r.Path = "/login"
			r.Method = "POST"
			r.Agent = "TestSync"
			r.Status = 401
			o.Account = "log in"
		}, func(i int, r *row, o *signal) { r.Status = 200 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, mode := range []string{"match", "miss", "single", "apart", "host", "point"} {
				a := New(NewBaseline(), Options{})
				for peer := 0; peer < 3; peer++ {
					for i := peer; i < tc.n; i += 3 {
						r, o := request(i), signal{}
						r.IP = fmt.Sprintf("192.0.2.%d", peer+1)
						tc.set(i, &r, &o)
						switch mode {
						case "miss":
							tc.miss(i, &r, &o)
						case "single":
							r.IP = "192.0.2.1"
						case "apart":
							r.Time = r.Time.Add(time.Duration(peer) * 48 * time.Hour)
						case "host":
							r.Host = fmt.Sprintf("%d.test", peer)
						case "point":
							r.Point = fmt.Sprintf("point-%d", peer)
						}
						r.Scope = r.Host + "|" + r.Point
						a.Add([]row{r}, []signal{o})
					}
					a.FinishVisit()
				}
				review := a.Report()
				if mode == "match" {
					if len(review.Rotations) != 1 {
						t.Fatalf("missing %s", tc.kind)
					}
					g := review.Rotations[0]
					if g.Rule != tc.kind || len(g.Addresses) != min(tc.n, 3) || !slices.IsSorted(g.Addresses) || g.Requests != tc.n || g.Reason == "" || len(g.Evidence) != len(g.Addresses) {
						t.Fatal(g)
					}
					for _, e := range g.Evidence {
						if !slices.Contains(g.Addresses, e.IP) || !strings.HasPrefix(e.Where, "test.log:") {
							t.Fatal(e)
						}
					}
				} else if len(review.Rotations) != 0 {
					t.Errorf("unexpected %s rotation for %s", tc.kind, mode)
				}
			}
		})
	}
}

func TestWeakSimilarityIsNotRotation(t *testing.T) {
	a := New(NewBaseline(), Options{})
	for i := 0; i < 12; i++ {
		r := request(i)
		r.IP = fmt.Sprintf("192.0.2.%d", i+1)
		r.Path = "/product/i41358"
		r.Agent = "Mozilla/5.0"
		a.Add([]row{r}, []detect.Observation{{ClientType: "browser"}})
		a.FinishVisit()
	}
	r := a.Report()
	if r.Total != 0 || len(r.Rotations) > 0 {
		t.Fatal("ordinary clients merged")
	}
}

func TestWindowExpiry(t *testing.T) {
	sweep := exercise(5, func(i int, r *row, o *signal) {
		r.Path = "/test"
		r.Method = []string{"GET", "HEAD", "POST", "OPTIONS", "PATCH"}[i]
		if i == 4 {
			r.Time = base.Add(10*time.Second + time.Microsecond)
		}
	})
	if find(sweep, "METHOD-SWEEP").ID != "" {
		t.Fatal("old method survived expiry")
	}
	noRetry := exercise(6, func(i int, r *row, o *signal) {
		r.Path = fmt.Sprint(i / 2)
		if i%2 == 0 {
			r.Status = 400
		}
	})
	if find(noRetry, "ADAPTIVE-RETRY").ID != "" {
		t.Fatal("unchanged retry")
	}
}

func TestBusyAddressCannotConsumeWholeRotationKey(t *testing.T) {
	a := New(NewBaseline(), Options{})
	for peer := 0; peer < 3; peer++ {
		if peer == 0 {
			for n := 0; n < 1200; n++ {
				r := request(n)
				r.Time = r.Time.Add(-24 * time.Hour)
				r.Path = "/api/orders/1"
				a.Add([]row{r}, []signal{{}})
			}
			a.FinishVisit()
		}
		for i := peer; i < 24; i += 3 {
			r := request(i)
			r.IP = fmt.Sprintf("192.0.2.%d", peer+1)
			r.Path = fmt.Sprintf("/api/orders/%d", 300+i)
			a.Add([]row{r}, []signal{{}})
		}
		a.FinishVisit()
	}
	got := a.Report()
	if !slices.Contains(got.Limits, "IP rotation") || len(got.Rotations) != 1 || got.Rotations[0].Requests != 24 {
		t.Fatalf("busy client hid a later independent group, %d groups %v", len(got.Rotations), got.Limits)
	}
}

func TestRotationIgnoresOrdinaryPageNumbers(t *testing.T) {
	a := New(NewBaseline(), Options{})
	for i := 0; i < 3; i++ {
		r := request(i)
		r.IP = fmt.Sprintf("192.0.2.%d", i+1)
		r.Path = "/catalog/page2.php"
		r.Query = "lang=en"
		a.Add([]row{r}, []signal{{ClientType: "browser"}})
		a.FinishVisit()
	}
	if got := a.Report(); len(got.Rotations) > 0 {
		t.Fatal("ordinary numbered catalog page generated a group")
	}
}
