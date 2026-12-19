package triage

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/lucidbit/argus-scan/internal/logs"
)

// The analyzer reads each client label's task markers once. Its result is
// the package function's for every request, across cache evictions.
func TestCachedTaskIDs(t *testing.T) {
	a := New(NewBaseline(), Options{})
	agents := []string{"Mozilla/5.0", "agent i4021 zzrun01", "probe%20i99887", "I12345 and i12345 zzabcd zzABCD", "", strings.Repeat("i1000 ", 200)}
	for n := 0; n < 9000; n++ {
		agent := agents[n%len(agents)]
		if n%3 == 0 {
			agent = fmt.Sprintf("tool/%d i%04d", n, 1000+n%50)
		}
		r := &logs.Request{Path: fmt.Sprintf("/t/i%d", 1000+n%7), Query: "x=zz" + strings.Repeat("q", n%5), Agent: agent, User: []string{"", "i5555"}[n%2]}
		if got, want := a.taskIDs(r), taskIDs(r); !slices.Equal(got, want) {
			t.Fatalf("%+v: %q, want %q", r, got, want)
		}
	}
	if len(a.agentTasks) > 4096 {
		t.Errorf("%d cached labels", len(a.agentTasks))
	}
}

func TestLazyPathFacts(t *testing.T) {
	a := New(NewBaseline(), Options{})
	for _, path := range []string{"/uploads/x.php", "/files/report.PDF", "/tmp/a.aspx", "/index.html", "/docs", "/a.jsp", "/backup.tar.gz", "/x"} {
		for round := 0; round < 2; round++ {
			info := a.describe(path)
			lower := strings.ToLower(path)
			dot := strings.Contains(lower, ".")
			for fact, pattern := range factPatterns {
				if got, want := info.is(fact), dot && pattern.MatchString(lower); got != want {
					t.Errorf("%s fact %d: %v, want %v", path, fact, got, want)
				}
			}
		}
	}
}
