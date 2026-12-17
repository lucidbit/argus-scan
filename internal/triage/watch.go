package triage

import (
	"bufio"
	_ "embed"
	"encoding/csv"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"
)

// Watch is a local, operator-supplied list. Dates are inclusive UTC days.
// A revoked prefix suppresses any older entry for that exact prefix.
type Watch struct {
	entries map[netip.Prefix]interval
	lengths []int
}
type interval struct {
	start, end time.Time
	revoked    bool
}

func ReadWatch(r io.Reader) (*Watch, error) { return readList(r, false) }

// ReadIndicators extends the local text syntax only for --ioc-file. A
// threat-intelligence CSV must never accidentally authorize exclusions.
func ReadIndicators(r io.Reader) (*Watch, error) { return readList(r, true) }

func readList(r io.Reader, csvAllowed bool) (*Watch, error) {
	s := bufio.NewScanner(r)
	w := &Watch{entries: map[netip.Prefix]interval{}}
	var used [129]bool
	var header map[string]int
	for n := 1; s.Scan(); n++ {
		if n > 100000 {
			return nil, fmt.Errorf("watch list exceeds 100,000 lines")
		}
		line := s.Text()
		if n == 1 {
			line = strings.TrimPrefix(line, "\ufeff")
		}
		bad := fmt.Errorf("invalid watch list at line %d (expected IP or CIDR, optionally followed by two YYYY-MM-DD dates or revoked)", n)
		var f []string
		var kind string
		if csvAllowed && (header != nil || n == 1 && (strings.HasPrefix(line, "indicator,") || strings.HasPrefix(line, `"indicator",`))) {
			cols, err := csv.NewReader(strings.NewReader(line)).Read()
			if err != nil {
				return nil, bad
			}
			if header == nil {
				header = map[string]int{}
				for i, label := range cols {
					switch label {
					case "indicator", "kind", "confidence", "source", "context", "valid_from", "valid_until", "framework", "revoked":
					default:
						return nil, bad
					}
					if _, ok := header[label]; ok {
						return nil, bad
					}
					header[label] = i
				}
				for _, label := range []string{"kind", "valid_from", "valid_until"} {
					if _, ok := header[label]; !ok {
						return nil, bad
					}
				}
				continue
			}
			if len(cols) != len(header) {
				return nil, bad
			}
			kind = cols[header["kind"]]
			if kind != "ip" && kind != "network" {
				return nil, bad
			}
			f = []string{cols[0], cols[header["valid_from"]], cols[header["valid_until"]]}
			if i, ok := header["revoked"]; ok {
				switch cols[i] {
				case "true", "1":
					f = []string{cols[0], "revoked"}
				case "false", "0", "":
				default:
					return nil, bad
				}
			}
		} else {
			line, _, _ = strings.Cut(line, "#")
			f = strings.Fields(line)
			if len(f) == 0 {
				continue
			}
		}
		p, v, ok := parseEntry(f, kind)
		if !ok {
			return nil, bad
		}
		if old, exists := w.entries[p]; exists {
			if old.revoked {
				continue
			}
			if !v.revoked {
				return nil, bad
			}
		}
		w.entries[p] = v
		used[p.Bits()] = true
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	for i := 128; i >= 0; i-- {
		if used[i] {
			w.lengths = append(w.lengths, i)
		}
	}
	return w, nil
}

func parseEntry(f []string, kind string) (netip.Prefix, interval, bool) {
	var v interval
	p, err := netip.ParsePrefix(f[0])
	if err != nil {
		a, e := netip.ParseAddr(f[0])
		if e != nil || a.Zone() != "" || kind == "network" {
			return p, v, false
		}
		a = a.Unmap()
		p = netip.PrefixFrom(a, a.BitLen())
	} else if p != p.Masked() || kind == "ip" {
		return p, v, false
	}
	switch len(f) {
	case 1:
	case 2:
		if f[1] != "revoked" {
			return p, v, false
		}
		v.revoked = true
	case 3:
		v.start, err = time.Parse(time.DateOnly, f[1])
		if err != nil {
			return p, v, false
		}
		if kind != "" && f[2] == "" {
			return p, v, true
		}
		end, e := time.Parse(time.DateOnly, f[2])
		if e != nil || end.Before(v.start) {
			return p, v, false
		}
		v.end = end.AddDate(0, 0, 1)
	default:
		return p, v, false
	}
	return p, v, true
}

// Contains applies the same date and revocation rules to an allowlist.
func (w *Watch) Contains(ip string, when time.Time) bool { return w.match(ip, when) != "" }

func (w *Watch) match(ip string, when time.Time) string {
	if w == nil {
		return ""
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	for _, n := range w.lengths {
		if n > addr.BitLen() {
			continue
		}
		v, ok := w.entries[netip.PrefixFrom(addr, n).Masked()]
		if !ok || v.revoked || when.Before(v.start) || !v.end.IsZero() && !when.Before(v.end) {
			continue
		}
		if addr.BitLen() == n {
			return high
		}
		return low
	}
	return ""
}

// This exact-address snapshot is historical context only. Each entry has
// an inclusive UTC interval ending no later than the source snapshot.
//
//go:embed dated.txt
var datedEntries string

var historical = func() *Watch {
	w, err := ReadWatch(strings.NewReader(datedEntries))
	if err != nil {
		panic(err)
	} // checked-in data, validated by the catalog tests
	return w
}()

// Local exact entries, including revocations and narrower validity ranges,
// replace the bundled one. A revoked network also withdraws bundled matches.
func (w *Watch) historicalMatch(ip string, when time.Time) bool {
	if when.Before(snapshotStart) || !when.Before(snapshotEnd) {
		return false
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	p := netip.PrefixFrom(a, a.BitLen())
	entry, ok := historical.entries[p]
	if !ok || entry.revoked || when.Before(entry.start) || !when.Before(entry.end) {
		return false
	}
	if w != nil {
		for _, n := range w.lengths {
			if n > a.BitLen() {
				continue
			}
			if local, ok := w.entries[netip.PrefixFrom(a, n).Masked()]; ok && (local.revoked || n == a.BitLen()) {
				return false
			}
		}
	}
	return true
}

var snapshotStart, snapshotEnd = func() (time.Time, time.Time) {
	var first, last time.Time
	for _, v := range historical.entries {
		if first.IsZero() || v.start.Before(first) {
			first = v.start
		}
		if v.end.After(last) {
			last = v.end
		}
	}
	return first, last
}()
