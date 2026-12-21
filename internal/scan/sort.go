package scan

import (
	"bufio"
	"cmp"
	"container/heap"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/lucidbit/argus-scan/internal/logs"
)

// InputOrder breaks timestamp ties consistently across arbitrary merge
// passes, including rotated, overlapping and out-of-order inputs.
type limits struct {
	run, visit     int
	disk, retained int64
	runs, fanIn    int
}

var defaults = limits{run: 32 << 20, visit: 8 << 20, disk: 64 << 30, retained: 64 << 20, runs: 8192, fanIn: 64}

type sorter struct {
	limits limits
	batch  []logs.Request
	order  []int
	used   int
	dir    string
	paths  []string
	// A full batch is sorted and written in the background while the next
	// one fills. pending delivers the result of the write in flight, and
	// spare is the buffer it returned.
	pending chan spilled
	spare   []logs.Request
}

type spilled struct {
	batch []logs.Request
	err   error
	used  int64 // bytes of temporary storage written
}

func compare(a, b *logs.Request) int {
	// Keep each client contiguous so address totals need no in-memory set.
	if d := strings.Compare(a.IP, b.IP); d != 0 {
		return d
	}
	if d := strings.Compare(a.Scope, b.Scope); d != 0 {
		return d
	}
	if d := a.Time.Compare(b.Time); d != 0 {
		return d
	}
	return cmp.Compare(a.InputOrder, b.InputOrder)
}

// Allow for the request struct, slice growth and string storage. Escaped
// controls can take more space than the original record.
func weight(r logs.Request) int {
	fields := len(r.IP) + len(r.Method) + len(r.Path) + len(r.Query) + len(r.User) + len(r.Agent) + len(r.Referer)
	return 472 + max(r.SourceBytes, fields) + len(r.File) + len(r.Scope) + len(r.Forwarded) + len(r.Peer) + len(r.RequestID) + len(r.Headers)
}

// add holds a record. Two batches can exist at once, one filling and one
// being written, so each takes half of the run allowance.
func (s *sorter) add(r logs.Request) error {
	s.batch = append(s.batch, r)
	s.used += weight(r)
	if s.used >= max(1, s.limits.run/2) {
		return s.spill()
	}
	return nil
}

// wait returns the result of the write in flight, if any.
func (s *sorter) wait() error {
	if s.pending == nil {
		return nil
	}
	done := <-s.pending
	s.pending, s.spare = nil, done.batch
	s.limits.disk -= done.used
	return done.err
}

func (s *sorter) cleanup() error {
	// A write still in flight after a failed scan must end before its
	// directory is removed. The scan has already reported the failure.
	_ = s.wait()
	if s.dir != "" {
		return os.RemoveAll(s.dir)
	}
	return nil
}

type budgetWriter struct {
	w    io.Writer
	left *int64
}

func (w budgetWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > *w.left {
		return 0, errors.New("temporary storage limit exceeded")
	}
	n, err := w.w.Write(p)
	*w.left -= int64(n)
	return n, err
}

// Sort inexpensive indices instead of swapping full requests.
func (s *sorter) orderBatch() []int {
	s.order = orderOf(s.batch, s.order)
	return s.order
}

func orderOf(batch []logs.Request, order []int) []int {
	order = slices.Grow(order[:0], len(batch))[:len(batch)]
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(i, j int) int { return compare(&batch[i], &batch[j]) })
	return order
}

// spill starts writing the batch as a sorted run and returns at once. It
// first waits for the previous write, so one write at most is in flight.
func (s *sorter) spill() error {
	if err := s.wait(); err != nil {
		return err
	}
	if len(s.paths) >= s.limits.runs {
		return errors.New("too many sort runs for one scan")
	}
	if s.dir == "" {
		dir, err := os.MkdirTemp("", "argus-*")
		if err != nil {
			return err
		}
		s.dir = dir
	}

	file, err := os.CreateTemp(s.dir, "run-*")
	if err != nil {
		return err
	}
	s.paths = append(s.paths, file.Name())
	batch, order := s.batch, s.order
	s.batch, s.order, s.spare, s.used = s.spare[:0], nil, nil, 0
	s.pending = make(chan spilled, 1)
	// The write draws on a copy of the storage allowance, and wait charges
	// what it used. Nothing else writes while it is in flight.
	go func(done chan<- spilled, allowed int64) {
		left := allowed
		out := bufio.NewWriterSize(budgetWriter{file, &left}, 128<<10)
		enc := frameWriter{out: out}
		var err error
		for _, i := range orderOf(batch, order) {
			if err = enc.write(&batch[i]); err != nil {
				break
			}
		}
		if err == nil {
			err = out.Flush()
		}
		err = errors.Join(err, file.Close())
		clear(batch)
		done <- spilled{batch[:0], err, allowed - left}
	}(s.pending, s.limits.disk)
	return nil
}

type run struct {
	current logs.Request
	number  int
	in      *bufio.Reader
}

func (r *run) next() error {
	return readFrame(r.in, &r.current)
}

type queue []*run

func (q queue) Len() int { return len(q) }
func (q queue) Less(i, j int) bool {
	if d := compare(&q[i].current, &q[j].current); d != 0 {
		return d < 0
	}
	return q[i].number < q[j].number
}

func (q queue) Swap(i, j int) { q[i], q[j] = q[j], q[i] }
func (q *queue) Push(x any)   { *q = append(*q, x.(*run)) }
func (q *queue) Pop() any     { n := len(*q) - 1; r := (*q)[n]; (*q)[n] = nil; *q = (*q)[:n]; return r }

func (s *sorter) sorted(ctx context.Context, emit func(logs.Request) error) error {
	if len(s.paths) == 0 {

		for _, i := range s.orderBatch() {
			r := s.batch[i]
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := emit(r); err != nil {
				return err
			}
			s.batch[i] = logs.Request{}
		}
		return nil
	}
	if len(s.batch) > 0 {
		if err := s.spill(); err != nil {
			return err
		}
	}
	if err := s.wait(); err != nil {
		return err
	}
	s.batch, s.order, s.spare = nil, nil, nil
	// Compact contiguous runs in bounded fan-in passes. Count source and
	// destination files against the same live disk allowance until close.
	for len(s.paths) > s.limits.fanIn {
		if s.limits.fanIn < 2 {
			return errors.New("invalid merge fan-in")
		}
		// Merging k runs into one removes k-1. When one merge is enough,
		// merge only the first runs it needs, so the least data is
		// rewritten. Contiguous runs keep ties in input order.
		if excess := len(s.paths) - s.limits.fanIn; excess < s.limits.fanIn {
			path, err := s.compact(ctx, s.paths[:excess+1])
			if err != nil {
				return err
			}
			s.paths = append([]string{path}, s.paths[excess+1:]...)
			continue
		}
		var next []string
		for len(s.paths) > 0 {
			n := min(len(s.paths), s.limits.fanIn)
			group := s.paths[:n]
			s.paths = s.paths[n:]
			if n == 1 {
				next = append(next, group[0])
				continue
			}
			path, err := s.compact(ctx, group)
			if err != nil {
				return err
			}
			next = append(next, path)
		}
		s.paths = next
	}
	return merge(ctx, s.paths, emit)
}

func (s *sorter) compact(ctx context.Context, paths []string) (string, error) {
	file, err := os.CreateTemp(s.dir, "merge-*")
	if err != nil {
		return "", err
	}
	out := bufio.NewWriterSize(budgetWriter{file, &s.limits.disk}, 128<<10)
	enc := frameWriter{out: out}
	err = merge(ctx, paths, func(r logs.Request) error { return enc.write(&r) })
	if err == nil {
		err = out.Flush()
	}
	if err = errors.Join(err, file.Close()); err != nil {
		return "", err
	}
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return "", err
		}
		if err := os.Remove(path); err != nil {
			return "", err
		}
		s.limits.disk += info.Size()
	}
	return file.Name(), nil
}

func merge(ctx context.Context, paths []string, emit func(logs.Request) error) error {
	var q queue
	for i, path := range paths {
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		defer file.Close() // at most one open file per run
		r := &run{number: i, in: bufio.NewReaderSize(file, 64<<10)}
		if err := r.next(); err != nil {
			return fmt.Errorf("reading temporary run: %w", err)
		}
		q = append(q, r)
	}
	heap.Init(&q)
	for len(q) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := emit(q[0].current); err != nil {
			return err
		}
		switch err := q[0].next(); err {
		case nil:
			heap.Fix(&q, 0)
		case io.EOF:
			heap.Pop(&q)
		default:
			return fmt.Errorf("reading temporary run: %w", err)
		}
	}
	return nil
}
