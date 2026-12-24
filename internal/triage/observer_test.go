package triage

import (
	"slices"
	"testing"

	"github.com/lucidbit/argus-scan/internal/detect"
	"github.com/lucidbit/argus-scan/internal/logs"
)

func TestHistoricalCheckRepeatedOnEachRequest(t *testing.T) {
	a := New(NewBaseline(), Options{})
	for p, window := range historical.entries {
		r := logs.Request{IP: p.Addr().String(), Time: window.start, Method: "GET", Path: "/", Status: 200}
		n := 0
		for i := 1; i <= 3; i++ {
			r.Line = i
			err := a.Observe([]logs.Request{r}, []detect.Observation{{}}, func(_ *logs.Request, h []RequestHit) error {
				if !slices.ContainsFunc(h, func(x RequestHit) bool { return x.ID == "HISTORICAL-IP" }) {
					t.Fatal(i, h)
				}
				n++
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		if n != 3 {
			t.Fatal(n)
		}
		return
	}
	t.Fatal("missing historical snapshot")
}
