package scan

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/lucidbit/argus-scan/internal/hunt"
	"github.com/lucidbit/argus-scan/internal/logs"
	"github.com/lucidbit/argus-scan/internal/triage"
)

func TestObserverIndependence(t *testing.T) {
	root := temporaryRoot(t)
	ctx := context.Background()
	var input strings.Builder
	for i := 0; i < 65; i++ {
		fmt.Fprintf(&input, `{"time":"2026-12-15T09:14:%02dZ","ip":"192.0.2.21","host":"reports.example.test","method":"GET","path":"/internal/export","status":200,"bytes":101,"observation_point":"origin","user_agent":"Browser"%s}`+"\n", i%60, []string{`,"query":"all=1"`, "", `,"query":""`}[i%3])
	}
	l := defaults
	l.run = 1
	l.fanIn = 4
	l.visit = 1650
	scan := func(cb triage.RequestObserver) (*Result, error) {
		return analyze(ctx, []logs.Input{{Path: "-"}}, strings.NewReader(input.String()), nil, l, Options{OnRequest: cb, Triage: triage.Options{Keyword: "export"}})
	}
	want, err := scan(nil)
	if err != nil || want.Segments < 10 {
		t.Fatal(err)
	}
	for _, mode := range []string{"empty", "none", "some", "all"} {
		var c hunt.Catalog
		switch mode {
		case "none":
			err = c.Embedded()
		case "some":
			_, err = c.Local("../../docs/design/rule-packs/example/rules/export-all.json", true)
		case "all":
			_, err = c.Local("../../docs/design/rule-packs/example/variants/path-only/export-all.json", true)
		}
		if err != nil {
			t.Fatal(err)
		}
		review, err := hunt.New(ctx, &c, "test", nil, false)
		if err != nil {
			t.Fatal(err)
		}
		got, err := scan(review.Observe)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatal(mode, "native projection changed", err)
		}
		if err := review.Finish(ctx, got.Stats, 0, got.Review.Total, 0, true, nil); err != nil {
			t.Fatal(err)
		}
		if review.Counts.Matching != 65 || review.Counts.Leads != map[string]int{"all": 65, "some": 22}[mode] {
			t.Fatal(mode, review.Counts)
		}
		if mode == "some" && (review.Coverage[0].Unknown != 22 || review.Coverage[0].Miss != 21) {
			t.Fatal(review.Coverage)
		}
		if err := review.Close(); err != nil {
			t.Fatal(err)
		}
		assertEmpty(t, root)
	}
	stop := errors.New("sink failed")
	if _, err := scan(func(*logs.Request, []triage.RequestHit) error { return stop }); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	assertEmpty(t, root)
}
