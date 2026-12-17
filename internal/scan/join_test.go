package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lucidbit/argus-scan/internal/logs"
)

func TestJoinAcrossDiskRuns(t *testing.T) {
	root := temporaryRoot(t)
	dir := t.TempDir()
	for name, point := range map[string]string{"first": "origin", "second": "edge"} {
		row := fmt.Sprintf(`{"ts":1234,"ip":"192.0.2.2","host":"site.test","path":"/.env","method":"GET","request_id":"sample","status":403,"observation_point":%q}`, point)
		if err := os.WriteFile(filepath.Join(dir, name), []byte(row), 0600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := logs.Expand([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	l := defaults
	l.run = 1
	r, err := analyze(context.Background(), files, nil, nil, l, Options{})
	if err != nil || r.Stats.Requests != 1 || r.Correlation.Joined != 1 || r.Review.Total != 1 {
		t.Fatal("join lost", err)
	}
	e := r.Review.Incidents[0].Checks[0].Evidence
	if e.FileNumber != 1 || e.Edge == nil || e.Edge.FileNumber != 2 {
		t.Fatal(e)
	}
	assertEmpty(t, root)
}

func TestJoinIndexSaturationAndVerification(t *testing.T) {
	var j joinIndex
	r := logs.Request{Time: time.Unix(42, 0), IP: "192.0.2.2", Method: "GET", Path: "/", Host: "app.test", Point: "edge", FileNumber: 1, Line: 1}
	for i := 0; i <= maxIDs; i++ {
		r.RequestID = fmt.Sprint(i)
		r.InputOrder = i + 1
		j.observe(&r)
	}
	r.Point, r.FileNumber = "origin", 2
	// Reuse an admitted ID after the limit. It must still be checked.
	r.InputOrder++
	r.RequestID = "1"
	r.Path = "/different"
	j.observe(&r)
	r.RequestID, r.Path = "2", "/"
	r.InputOrder++
	j.observe(&r)
	s := logs.Stats{Requests: maxIDs + 3, Files: []logs.FileStats{{SHA256: "ok"}, {SHA256: "ok"}}}
	c := j.decide(&s)
	if c.Joined != 1 || c.Ambiguous != 1 || c.Unindexed != 1 {
		t.Fatal(c)
	}

	for _, source := range []logs.FileStats{{}, {SHA256: "ok", Skipped: 1}} {
		var pairIndex joinIndex
		pairIndex.observe(&r)
		edge := r
		edge.FileNumber, edge.Point = 1, "edge"
		pairIndex.observe(&edge)
		s.Files[0] = source
		c = pairIndex.decide(&s)
		if c.Joined != 0 || c.Ambiguous != 1 {
			t.Fatalf("incomplete source used for corroboration: %+v", source)
		}
	}
}

func TestSingleSourceDoesNotConsumeJoinIndex(t *testing.T) {
	var input strings.Builder
	for i := 0; i <= maxIDs; i++ {
		fmt.Fprintf(&input, `{"ts":%d,"ip":"192.0.2.%d","method":"GET","path":"/","host":"site.test","request_id":"id%d","status":200,"user_agent":"Reader"}`+"\n", 1234+i/10, i%200+1, i)
	}
	r, err := Run(context.Background(), []logs.Input{{Path: "-"}}, strings.NewReader(input.String()), nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.Stats.Requests != maxIDs+1 || r.Correlation.Unindexed != 0 || r.Stats.Incomplete() || r.Review.Total != 0 {
		t.Fatalf("unexpected limit or findings after %d requests, unindexed %d", r.Stats.Requests, r.Correlation.Unindexed)
	}
}

func TestJoinHeaderBudget(t *testing.T) {
	j := joinIndex{headerBytes: maxHeaderBytes}
	r := logs.Request{Time: time.Unix(42, 0), IP: "192.0.2.9", Host: "shop.test", Path: "/", Method: "GET", RequestID: "first", Point: "edge", Status: 200, FileNumber: 1, InputOrder: 1, Referer: "https://shop.test/billing"}
	j.observe(&r)
	r.FileNumber, r.InputOrder, r.Point, r.Referer = 2, 2, "origin", ""
	j.observe(&r)
	s := logs.Stats{Requests: 2, Files: []logs.FileStats{{SHA256: "ok"}, {SHA256: "ok"}}}
	c := j.decide(&s)
	if c.Joined != 0 || c.Ambiguous != 1 || s.Requests != 2 || !strings.Contains(c.Examples[0].Reason, "header budget") {
		t.Fatal(c)
	}
}
