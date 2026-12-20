package scan

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lucidbit/argus-scan/internal/logs"
)

func TestRelayKeepsOrderAndStops(t *testing.T) {
	before := runtime.NumGoroutine()
	produce := func(n int) func(context.Context, func(logs.Request) error) error {
		return func(_ context.Context, emit func(logs.Request) error) error {
			for i := 1; i <= n; i++ {
				if err := emit(logs.Request{InputOrder: i}); err != nil {
					return err
				}
			}
			return nil
		}
	}
	next := 1
	if err := relay(context.Background(), produce(10*relayBatch+7), func(r logs.Request) error {
		if r.InputOrder != next {
			return fmt.Errorf("record %d, want %d", r.InputOrder, next)
		}
		next++
		return nil
	}); err != nil || next != 10*relayBatch+8 {
		t.Fatal(err, next)
	}
	// A consumer error stops the producer and is returned.
	stop, calls := errors.New("stop"), 0
	if err := relay(context.Background(), produce(1_000_000), func(logs.Request) error {
		calls++
		if calls == 100 {
			return stop
		}
		return nil
	}); !errors.Is(err, stop) || calls != 100 {
		t.Fatal(err, calls)
	}
	// A producer error reaches the caller after the records before it.
	broken := errors.New("damaged run")
	calls = 0
	if err := relay(context.Background(), func(_ context.Context, emit func(logs.Request) error) error {
		for i := 0; i < 3; i++ {
			emit(logs.Request{})
		}
		return broken
	}, func(logs.Request) error { calls++; return nil }); !errors.Is(err, broken) || calls != 3 {
		t.Fatal(err, calls)
	}
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if runtime.NumGoroutine() > before {
		t.Errorf("%d goroutines left", runtime.NumGoroutine()-before)
	}
}

// Long records end a relay batch early, so the records between the stages
// stay within a few batches of bytes, not of counts.
func TestRelayBoundsBytes(t *testing.T) {
	var ahead atomic.Int64
	held := int64(0)
	err := relay(context.Background(), func(_ context.Context, emit func(logs.Request) error) error {
		for i := 0; i < 2000; i++ {
			ahead.Add(1)
			if err := emit(logs.Request{SourceBytes: 600 << 10}); err != nil {
				return err
			}
		}
		return nil
	}, func(logs.Request) error {
		// The producer runs ahead by at most the queued and the filling
		// batches, of two records each.
		held = max(held, ahead.Add(-1)+1)
		time.Sleep(10 * time.Microsecond)
		return nil
	})
	if err != nil || held > 2*(relayQueued+3) {
		t.Fatalf("%v, %d records held", err, held)
	}
}

// Background writes and partial compaction keep the order of a stable
// in-memory sort, for every fan-in.
func TestBackgroundSpillOrder(t *testing.T) {
	root := temporaryRoot(t)
	rng := rand.New(rand.NewSource(7))
	base := time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)
	var records []logs.Request
	for i := 1; i <= 3000; i++ {
		records = append(records, logs.Request{IP: fmt.Sprintf("192.0.2.%d", rng.Intn(40)), Scope: fmt.Sprintf("|app%d", rng.Intn(3)),
			Time: base.Add(time.Duration(rng.Intn(600)) * time.Second), InputOrder: i, Path: "/p"})
	}
	want := slices.Clone(records)
	slices.SortStableFunc(want, func(a, b logs.Request) int { return compare(&a, &b) })
	for _, fanIn := range []int{2, 3, 5, 31, 64} {
		s := sorter{limits: defaults}
		s.limits.run, s.limits.fanIn = 60*weight(records[0]), fanIn
		for _, r := range records {
			if err := s.add(r); err != nil {
				t.Fatal(err)
			}
		}
		runs := len(s.paths)
		var got []int
		if err := s.sorted(context.Background(), func(r logs.Request) error { got = append(got, r.InputOrder); return nil }); err != nil {
			t.Fatal(fanIn, err)
		}
		if runs < 90 || len(got) != len(want) {
			t.Fatalf("fan-in %d: %d runs, %d records", fanIn, runs, len(got))
		}
		for i := range want {
			if got[i] != want[i].InputOrder {
				t.Fatalf("fan-in %d: record %d is %d, want %d", fanIn, i, got[i], want[i].InputOrder)
			}
		}
		if err := s.cleanup(); err != nil {
			t.Fatal(err)
		}
		assertEmpty(t, root)
	}
}
