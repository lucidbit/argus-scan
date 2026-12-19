package logs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"

	"github.com/lucidbit/argus-scan/internal/safe"
)

// VerifiedLine holds a single bounded record until the complete physical
// source has been hashed. No bytes are returned for changed or damaged
// inputs, including gzip files with a readable prefix but bad trailer.
func VerifiedLine(ctx context.Context, src Input, stdin io.Reader, digest string, line int) (string, error) {
	remaining := maxExpanded
	hash := sha256.New()
	var text string
	current := 0
	err := readHashed(ctx, src, stdin, &remaining, hash, func(b []byte, _, _ int64) error {
		current++
		if current == line {
			text = string(b)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), digest) {
		return "", errors.New("source digest changed, evidence unavailable")
	}
	if text == "" {
		return "", errors.New("line missing, empty or too large")
	}
	return safe.Text(text), nil
}

type Sample struct {
	Lines, Headers, Skipped int
	Formats                 map[string]int
	Available               map[string]int
}

// Inspect samples the first 500 lines of an input. An archive's lines are
// those of its members in archive order.
func Inspect(ctx context.Context, src Input, stdin io.Reader) (Sample, error) {
	if src.Err != nil {
		return Sample{}, src.Err
	}
	limit := errors.New("sample complete")
	remaining := maxExpanded
	s := Sample{Formats: map[string]int{}, Available: map[string]int{}}
	sample := func(o *opened) error {
		var p Parser
		return readText(ctx, o, &remaining, func(b []byte, _, _ int64) error {
			r, format := p.Parse(string(b))
			s.Lines++
			switch format {
			case "header":
				s.Headers++
			case "":
				s.Skipped++
			default:
				s.Formats[format]++
				for key, set := range map[string]bool{"method": r.Method != "", "target": r.Path != "", "host": r.Host != "", "peer": r.IP != "", "user_agent": r.Client() != "-", "status": r.Status > 0, "origin_status": r.Origin() > 0, "edge_action": r.EdgeAction != "", "forwarded_chain": r.Forwarded != "", "request_id": r.RequestID != ""} {
					if set {
						s.Available[key]++
					}
				}
			}
			if s.Lines == 500 {
				return limit
			}
			return nil
		})
	}
	var walk func(u unit, o *opened) error
	walk = func(u unit, o *opened) error {
		defer o.close()
		if o.archive == nil {
			return sample(o)
		}
		list, err := members(u, o.archive)
		if err != nil {
			return err
		}
		for _, m := range list {
			child, err := openUnit(ctx, m, &remaining, io.Discard)
			if err != nil {
				return err
			}
			if err := walk(m, child); err != nil {
				return err
			}
		}
		return nil
	}
	o, err := resolve(ctx, src, stdin, &remaining, io.Discard)
	if err == nil {
		err = walk(unit{path: src.Path, name: src.Path}, o)
	}
	if errors.Is(err, limit) {
		err = nil
	}
	return s, err
}
