// Package triage ranks historical observations independently of framework
// attribution. Its two passes share the scanner's stream and sorted runs.
package triage

import (
	"encoding/binary"
	"hash/maphash"
	"strings"

	"github.com/lucidbit/argus-scan/internal/logs"
)

// A digest avoids keeping a reference to a potentially megabyte-long line.
// Keys only compare for equality within one process, so two 64-bit hashes
// with random seeds suffice: a client cannot predict the seeds to make
// distinct values collide, and 128 bits make an accidental collision
// negligible.
type key [16]byte

var (
	seeds   = [2]maphash.Seed{maphash.MakeSeed(), maphash.MakeSeed()}
	emptyID = digest("")
)

func id(s string) key {
	if s == "" {
		return emptyID
	}
	return digest(s)
}

func digest(s string) key {
	var k key
	binary.LittleEndian.PutUint64(k[:8], maphash.String(seeds[0], s))
	binary.LittleEndian.PutUint64(k[8:], maphash.String(seeds[1], s))
	return k
}

type pageKey struct {
	scope key
	size  int64
	echo  bool
}
type page struct {
	paths, dirs []key
	known       bool
}

func addDistinct(keys []key, k key, maximum int) []key {
	if len(keys) >= maximum {
		return keys
	}
	for _, v := range keys {
		if v == k {
			return keys
		}
	}
	return append(keys, k)
}

type route struct {
	small        int
	largestSmall int64
	// clients holds the distinct clients that got a body, in the order
	// they appeared, up to one more than a rarely used route can have.
	clients []key
}

// rareClients is the most clients a rarely used script can have.
const rareClients = 5

func (a *route) rare() bool { return a != nil && len(a.clients) <= rareClients }

// only reports a route that answered this one client and no other.
func (a *route) only(client key) bool {
	return a != nil && len(a.clients) == 1 && a.clients[0] == client
}

type routeKey struct{ app, path key }
type Baseline struct {
	MaxPaths              int
	pages                 map[pageKey]*page
	routes                map[routeKey]*route
	PageLimit, RouteLimit bool
}

func NewBaseline() *Baseline {
	return &Baseline{MaxPaths: DefaultConfig().MaxBaselinePaths, pages: make(map[pageKey]*page), routes: make(map[routeKey]*route)}
}

func body(r *logs.Request) bool {
	return r.Status >= 200 && r.Status < 300 && r.Status != 204 && r.Status != 205 && r.Method != "HEAD" && r.Size > 0
}

// Learn from all clients of the same virtual host and observation point.
// Model both a fixed response and a template echoing the request target.
func (b *Baseline) Observe(row logs.Request) {
	r := &row
	if !body(r) {
		return
	}
	app, path := id(r.Scope), id(r.Path)
	routeID := routeKey{app, path}
	a := b.routes[routeID]
	if a == nil {
		if len(b.routes) < b.MaxPaths {
			a = &route{clients: []key{id(r.IP)}}
			b.routes[routeID] = a
		} else {
			b.RouteLimit = true
		}
	} else {
		a.clients = addDistinct(a.clients, id(r.IP), rareClients+1)
	}
	if a != nil && r.Size < 1_000_000 {
		a.small++
		a.largestSmall = max(a.largestSmall, r.Size)
	}
	for _, echo := range []bool{false, true} {
		k := pageKey{app, r.Size, echo}
		if echo {
			k.size -= int64(len(r.URI()))
			if k.size <= 0 {
				continue
			}
		}
		p := b.pages[k]
		if p == nil {
			if len(b.pages) >= 131072 {
				b.PageLimit = true
				continue
			}
			p = &page{}
			b.pages[k] = p
		}
		if p.known || len(p.dirs) >= 5 && len(p.paths) >= 20 {
			continue
		}
		p.paths = addDistinct(p.paths, path, 20)
		if len(p.dirs) < 5 {
			top, _, _ := strings.Cut(strings.TrimPrefix(r.Path, "/"), "/")
			if top != "" {
				p.dirs = addDistinct(p.dirs, id(top), 5)
			}
		}
		if len(p.paths) >= 20 && len(p.dirs) >= 5 {
			p.known = true
			p.paths, p.dirs = nil, nil
		}
	}
}

func (b *Baseline) Classify(r *logs.Request) {
	if !body(r) {
		return
	}
	app := id(r.Scope)
	for _, k := range []pageKey{{app, r.Size, false}, {app, r.Size - int64(len(r.URI())), true}} {
		if b.PageLimit && b.pages[k] == nil && k.size > 0 {
			r.CatchUnknown = true
		}
		if p := b.pages[k]; p != nil && p.known {
			r.CatchUnknown = false
			r.CatchAll = true
			return
		}
	}
}

func outcome(r *logs.Request) string {
	status := r.ResponseStatus()
	switch {
	case r.CatchAll:
		return "catch-all"
	case status < 200:
		return "unknown"
	case status < 300:
		return "2xx"
	case status < 400:
		return "redirect"
	case status == 401 || status == 403 || status == 429:
		return "denied"
	case status == 404 || status == 410:
		return "not-found"
	case status < 500:
		return "rejected"
	case status < 600:
		return "server-error"
	default:
		return "unknown"
	}
}
