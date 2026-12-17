package triage

import (
	"container/list"
	"time"
)

// Track the latest N observations. Once the oldest is inside the window
// the threshold is met, regardless of how many earlier requests existed.
type ticks struct {
	times []time.Time
	next  int
}

func (t *ticks) hit(now time.Time, n int, window time.Duration) bool {
	if t.times == nil {
		t.times = make([]time.Time, 0, min(n, 12))
	}
	if len(t.times) < n {
		t.times = append(t.times, now)
	} else {
		t.times[t.next] = now
		t.next = (t.next + 1) % n
	}
	return t.full(now, n, window)
}
func (t *ticks) full(now time.Time, n int, window time.Duration) bool {
	if len(t.times) < n {
		return false
	}
	// next is the oldest slot in a full ring, zero during initial fill.
	i := (len(t.times) + t.next - n) % len(t.times)
	return now.Sub(t.times[i]) <= window
}

// Maintain only the N most recently seen distinct values. Repetition moves
// a key to the back but cannot raise the distinct count.
type recent struct {
	order list.List
	byKey map[key]*list.Element
}
type observation struct {
	when time.Time
	id   key
}

func (w *recent) hit(now time.Time, k key, n int, window time.Duration) bool {
	if w.byKey == nil {
		w.byKey = map[key]*list.Element{}
	}
	if old := w.byKey[k]; old != nil {
		old.Value.(*observation).when = now
		w.order.MoveToBack(old)
	} else if w.order.Len() == n {
		first := w.order.Front()
		item := first.Value.(*observation)
		delete(w.byKey, item.id)
		*item = observation{now, k}
		w.order.MoveToBack(first)
		w.byKey[k] = first
	} else {
		w.byKey[k] = w.order.PushBack(&observation{now, k})
	}
	return w.order.Len() == n && now.Sub(w.order.Front().Value.(*observation).when) <= window
}

type set map[key]struct{}

func (s *set) add(value string, threshold int) bool {
	if len(*s) < threshold {
		if *s == nil {
			*s = make(set)
		}
		(*s)[id(value)] = struct{}{}
	}
	return len(*s) >= threshold
}

// Most routes only see one method. Promote to a distinct-method window
// on the second one, keeping the latest timestamp of the first method.
type methodWindow struct {
	seen  bool
	first observation
	many  *recent
}

func (w *methodWindow) sweep(now time.Time, method key) bool {
	const span = 10 * time.Second
	if w.many == nil {
		if !w.seen || w.first.id == method {
			w.seen = true
			w.first = observation{now, method}
			return false
		}
		w.many = new(recent)
		w.many.hit(w.first.when, w.first.id, 5, span)
	}
	return w.many.hit(now, method, 5, span)
}
