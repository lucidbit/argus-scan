package triage

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const DefaultJoinIDs = 32768

// Config applies to one investigation. Route additions extend the built-in
// rules. They never replace the defaults or change how peers are trusted.
type Config struct {
	MaxVisits, MaxGroups, VisitGapMinutes           int
	MaxRoutes, MaxBaselinePaths, MaxJoinIDs         int
	MaxCandidates, MaxNumeric, MaxKeys              int
	Rate, Burst, LoginPosts, Refusals, HighRefusals int
	APITargets, BulkDownloads, VolumeMB             int
	MaxTimelineRows                                 int
	LoginPaths, APIPrefixes                         []string
}

func DefaultConfig() *Config {
	return &Config{
		MaxVisits: 500, MaxGroups: 100, VisitGapMinutes: 60,
		MaxRoutes: 1024, MaxBaselinePaths: 32768, MaxJoinIDs: DefaultJoinIDs,
		MaxCandidates: 32768, MaxNumeric: 20000, MaxKeys: 4096,
		Rate: 60, Burst: 300, LoginPosts: 20, Refusals: 10, HighRefusals: 50,
		APITargets: 500, BulkDownloads: 200, VolumeMB: 100, MaxTimelineRows: 1_000_000,
	}
}

// ReadConfig accepts a flat object. Explicit bounds and exact names keep
// typos, duplicate fields and null values from silently changing a review.
func ReadConfig(r io.Reader) (*Config, error) {
	c := DefaultConfig()
	numbers := map[string]struct {
		field *int
		max   int
	}{
		"max_visits":                  {&c.MaxVisits, 10000},
		"max_groups":                  {&c.MaxGroups, 2000},
		"visit_gap_minutes":           {&c.VisitGapMinutes, 1440},
		"max_routes_per_visit":        {&c.MaxRoutes, 8192},
		"max_baseline_paths":          {&c.MaxBaselinePaths, 262144},
		"max_join_ids":                {&c.MaxJoinIDs, 131072},
		"max_rotation_candidates":     {&c.MaxCandidates, 131072},
		"max_numeric_candidates":      {&c.MaxNumeric, 100000},
		"max_rotation_keys":           {&c.MaxKeys, 16384},
		"requests_per_minute":         {&c.Rate, 100000},
		"burst_per_minute":            {&c.Burst, 100000},
		"auth_failures_per_hour":      {&c.Refusals, 99},
		"high_auth_failures_per_hour": {&c.HighRefusals, 100},
		"login_submissions":           {&c.LoginPosts, 1000},
		"api_targets":                 {&c.APITargets, 100000},
		"bulk_downloads":              {&c.BulkDownloads, 100000},
		"volume_mb":                   {&c.VolumeMB, 1000000},
		"max_timeline_rows":           {&c.MaxTimelineRows, 10000000},
	}
	d := json.NewDecoder(r)
	bad := errors.New("config expects one JSON object")
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return nil, bad
	}
	seen := map[string]bool{}
	for d.More() {
		tok, err := d.Token()
		name, ok := tok.(string)
		if err != nil || !ok {
			return nil, bad
		}
		if seen[name] {
			return nil, fmt.Errorf("duplicate config setting %q", name)
		}
		seen[name] = true
		switch name {
		case "login_paths", "api_prefixes":
			var paths []string
			if err := d.Decode(&paths); err != nil || paths == nil || len(paths) > 64 {
				return nil, fmt.Errorf("%s expects an array of up to 64 paths", name)
			}
			for i, p := range paths {
				if len(p) < 2 || len(p) > 256 || p[0] != '/' || strings.ContainsAny(p, "?# \r\n\t") || name == "api_prefixes" && !strings.HasSuffix(p, "/") {
					return nil, fmt.Errorf("invalid path in %s (use /path or /prefix/ for API prefixes)", name)
				}
				paths[i] = strings.ToLower(p)
			}
			if name == "login_paths" {
				c.LoginPaths = paths
			} else {
				c.APIPrefixes = paths
			}
		default:
			spec, ok := numbers[name]
			if !ok {
				return nil, fmt.Errorf("unknown config setting %q", name)
			}
			var n int
			if err := d.Decode(&n); err != nil || n < 1 || n > spec.max {
				return nil, fmt.Errorf("%s expects an integer from 1 to %d", name, spec.max)
			}
			*spec.field = n
		}
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') {
		return nil, bad
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, bad
	}
	if c.Rate >= c.Burst {
		return nil, errors.New("requests_per_minute must be lower than burst_per_minute")
	}
	if c.Refusals >= c.HighRefusals {
		return nil, errors.New("auth_failures_per_hour must be lower than high_auth_failures_per_hour")
	}
	return c, nil
}
