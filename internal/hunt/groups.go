package hunt

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/lucidbit/argus-scan/internal/logs"
)

type Endpoint struct {
	Application string         `json:"application"`
	Method      string         `json:"method"`
	Path        string         `json:"path"`
	Source      int            `json:"source,omitempty"`
	Requests    int            `json:"requests"`
	Clients     int            `json:"clients"`
	First       time.Time      `json:"first"`
	Last        time.Time      `json:"last"`
	Outcomes    map[string]int `json:"outcomes"`
	Examples    []Record       `json:"examples"`
}

func (e *Endpoint) Name() string {
	if e.Application == "" {
		return fmt.Sprintf("Unknown host · source %d", e.Source)
	}
	if e.Source > 0 {
		return fmt.Sprintf("%s · source %d", e.Application, e.Source)
	}
	return e.Application
}

func (r Record) rank() int {
	switch r.Review {
	case "origin_recorded":
		for _, o := range r.Observations {
			if (&logs.Request{Point: o.Point}).AtOrigin() && o.Status != nil && *o.Status >= 200 && *o.Status < 300 {
				return 0
			}
		}
		return 3
	case "upstream_reported":
		for _, o := range r.Observations {
			if o.Upstream >= 200 && o.Upstream < 300 {
				return 1
			}
		}
		return 3
	case "conflict":
		return 2
	case "catch_all":
		return 5
	case "blocked":
		return 6
	default:
		return 4
	}
}

func earlier(a, b Record) int {
	return cmp.Or(cmp.Compare(a.rank(), b.rank()), a.Timestamp.Compare(b.Timestamp), strings.Compare(a.ID, b.ID))
}

// Keep the best representative of each outcome first. Fill remaining places
// with earlier records of the same outcome.
func (e *Endpoint) retain(r Record) {
	e.Examples = append(e.Examples, r)
	slices.SortFunc(e.Examples, earlier)
	if len(e.Examples) <= 3 {
		return
	}
	// Prefer the earliest distinct representatives. Remove the last
	// duplicate, or the weakest representative if all four differ.
	drop := 3
outer:
	for i := 3; i > 0; i-- {
		for j := 0; j < i; j++ {
			if e.Examples[i].Review == e.Examples[j].Review {
				drop = i
				break outer
			}
		}
	}
	e.Examples = slices.Delete(e.Examples, drop, drop+1)
}

func compareEndpoint(a, b *Endpoint) int {
	return cmp.Or(cmp.Compare(a.Examples[0].rank(), b.Examples[0].rank()), cmp.Compare(b.Requests, a.Requests), a.First.Compare(b.First), strings.Compare(a.Examples[0].ID, b.Examples[0].ID))
}

// Scan order keeps each client contiguous. For adjacent partial reductions
// of the same endpoint the only possible repeated client is at the seam.
type bucket struct {
	Key                    string
	StartClient, EndClient string
	Endpoint
}

func (b *bucket) merge(next *bucket) {
	b.Requests += next.Requests
	b.Clients += next.Clients
	if b.EndClient == next.StartClient {
		b.Clients--
	}
	b.EndClient = next.EndClient
	if next.First.Before(b.First) {
		b.First = next.First
	}
	if next.Last.After(b.Last) {
		b.Last = next.Last
	}
	for k, v := range next.Outcomes {
		b.Outcomes[k] += v
	}
	for _, ex := range next.Examples {
		b.retain(ex)
	}
}

// Merge consecutive runs in input order to keep client counts exact.
// A small fan-in bounds open files and avoids repeatedly serializing
// request examples as the number of distinct endpoints grows.
const mergeWidth = 8

type groups struct {
	separate      bool
	entries       map[string]*bucket
	weight, limit int
	dir           string
	levels        [][]string
	final         []string
	ctx           context.Context
	diskBytes     int64
}

func (g *groups) add(row *logs.Request, r Record) error {
	if g.entries == nil {
		g.entries = map[string]*bucket{}
	}
	if g.limit == 0 {
		g.limit = 12 << 20
	}
	src := 0
	if g.separate || r.Host == "" {
		src = row.FileNumber
	}
	h := sha256.New()
	host := row.Host
	if row.HostInferred {
		host = ""
	}
	fmt.Fprintf(h, "%d:%d:%s%d:%s%s", src, len(host), host, len(row.Method), row.Method, row.Path)
	key := hex.EncodeToString(h.Sum(nil))
	b := g.entries[key]
	if b == nil {
		b = &bucket{Key: key, StartClient: r.Client, Endpoint: Endpoint{Application: r.Host, Method: r.Method, Path: r.Path, Source: src, First: r.Timestamp, Last: r.Timestamp, Outcomes: map[string]int{}}}
		g.entries[key] = b
		g.weight += 1024
	}
	if b.EndClient != r.Client {
		b.Clients++
		b.EndClient = r.Client
	}
	b.Requests++
	b.Outcomes[r.Review]++
	if r.Timestamp.Before(b.First) {
		b.First = r.Timestamp
	}
	if r.Timestamp.After(b.Last) {
		b.Last = r.Timestamp
	}
	weight := func() int {
		n := 0
		for _, ex := range b.Examples {
			n += 1024 + len(ex.Hits)*384
		}
		return n
	}
	old := weight()
	b.retain(r)
	g.weight += weight() - old
	if g.weight >= g.limit {
		return g.flush()
	}
	return nil
}

func (g *groups) close() error {
	if g.dir == "" {
		return nil
	}
	return os.RemoveAll(g.dir)
}

// Charge temporary writes, including intermediate merges, separately
// from the scanner's native sort allowance.
type runWriter struct {
	w io.Writer
	g *groups
}

func (w *runWriter) Write(p []byte) (int, error) {
	w.g.diskBytes += int64(len(p))
	if w.g.diskBytes > 64<<30 {
		return 0, errors.New("hunt summaries exceeded 64 GiB of temporary writes. Narrow the time window")
	}
	return w.w.Write(p)
}

func (g *groups) write(fn func(*json.Encoder) error) (string, error) {
	if g.dir == "" {
		dir, err := os.MkdirTemp("", "argus-leads-*")
		if err != nil {
			return "", err
		}
		g.dir = dir
	}
	f, err := os.CreateTemp(g.dir, "run-*")
	if err != nil {
		return "", err
	}
	w := bufio.NewWriter(&runWriter{w: f, g: g})
	err = fn(json.NewEncoder(w))
	return f.Name(), errors.Join(err, w.Flush(), f.Close())
}

func (g *groups) sorted() []*bucket {
	all := make([]*bucket, 0, len(g.entries))
	for _, b := range g.entries {
		all = append(all, b)
	}
	slices.SortFunc(all, func(a, b *bucket) int { return strings.Compare(a.Key, b.Key) })
	return all
}

func (g *groups) flush() error {
	if err := g.ctx.Err(); err != nil {
		return err
	}
	name, err := g.write(func(out *json.Encoder) error {
		for _, b := range g.sorted() {
			if err := out.Encode(b); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	g.entries = nil
	g.weight = 0
	for level := 0; ; level++ {
		if level == len(g.levels) {
			g.levels = append(g.levels, nil)
		}
		g.levels[level] = append(g.levels[level], name)
		if len(g.levels[level]) < mergeWidth {
			return nil
		}
		name, err = g.combine(g.levels[level])
		if err != nil {
			return err
		}
		g.levels[level] = nil
	}
}

func readBucket(dec *json.Decoder) (*bucket, error) {
	var b bucket
	err := dec.Decode(&b)
	if err == io.EOF {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(b.Examples) == 0 || b.Outcomes == nil {
		return nil, errors.New("invalid temporary endpoint record")
	}
	return &b, nil
}

func (g *groups) walkRuns(names []string, visit func(*bucket) error) error {
	decoders := make([]*json.Decoder, len(names))
	heads := make([]*bucket, len(names))
	for i, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		defer f.Close()
		decoders[i] = json.NewDecoder(f)
		heads[i], err = readBucket(decoders[i])
		if err != nil {
			return err
		}
	}
	for {
		if err := g.ctx.Err(); err != nil {
			return err
		}
		var first *bucket
		for _, b := range heads {
			if b != nil && (first == nil || b.Key < first.Key) {
				first = b
			}
		}
		if first == nil {
			return nil
		}
		for i, b := range heads {
			if b == nil || b.Key != first.Key {
				continue
			}
			if b != first {
				first.merge(b)
			}
			next, err := readBucket(decoders[i])
			if err != nil {
				return err
			}
			heads[i] = next
		}
		if err := visit(first); err != nil {
			return err
		}
	}
}

func (g *groups) combine(names []string) (string, error) {
	name, err := g.write(func(out *json.Encoder) error {
		return g.walkRuns(names, func(b *bucket) error { return out.Encode(b) })
	})
	if err != nil {
		return "", err
	}
	for _, in := range names {
		if err := os.Remove(in); err != nil {
			return "", err
		}
	}
	return name, nil
}

func (g *groups) each(fn func(*Endpoint) error) error {
	if len(g.final) > 0 {
		return g.walkRuns(g.final, func(b *bucket) error { return fn(&b.Endpoint) })
	}
	for _, b := range g.sorted() {
		if err := fn(&b.Endpoint); err != nil {
			return err
		}
	}
	return nil
}

func (g *groups) finish(ctx context.Context, res *Result) error {
	g.ctx = ctx
	if len(g.levels) > 0 && len(g.entries) > 0 {
		if err := g.flush(); err != nil {
			return err
		}
	}
	// Runs at higher levels are older. Stream the final merge directly
	// into the review and CSV so neither requires another full copy.
	for _, runs := range g.levels {
		g.final = slices.Concat(runs, g.final)
		if len(g.final) > mergeWidth {
			start := len(g.final) - mergeWidth
			name, err := g.combine(g.final[start:])
			if err != nil {
				return err
			}
			g.final = append(g.final[:start], name)
		}
	}
	count := 0
	err := g.each(func(e *Endpoint) error {
		count += e.Requests
		res.EndpointCount++
		if i, _ := slices.BinarySearchFunc(res.Endpoints, e, compareEndpoint); i < 20 {
			res.Endpoints = slices.Insert(res.Endpoints, i, e)
			if len(res.Endpoints) > 20 {
				res.Endpoints[20] = nil
				res.Endpoints = res.Endpoints[:20]
			}
		}
		return nil
	})
	if err == nil && count != res.Counts.Leads {
		return errors.New("endpoint totals do not reconcile")
	}
	return err
}
