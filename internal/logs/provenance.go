package logs

import (
	"net/netip"
	"slices"
	"strings"
	"time"
)

// JoinedSource describes the other physical row of a verified request.
// Its client, target and method have already been checked for equality.
type JoinedSource struct {
	SuppliedAgent   bool      `json:"supplied_user_agent,omitempty"`
	SuppliedReferer bool      `json:"supplied_referer,omitempty"`
	Point           string    `json:"observation_point"`
	Where           string    `json:"where"`
	FileNumber      int       `json:"source"`
	Line            int       `json:"line"`
	Offset          int64     `json:"offset"`
	Peer            string    `json:"peer"`
	Time            time.Time `json:"time"`
	Precision       string    `json:"time_precision"`
	Size            *int64    `json:"size"`
}

type EdgeObservation struct {
	JoinedSource
	Action       string `json:"edge_action,omitempty"`
	Status       *int   `json:"edge_status"`
	OriginStatus int    `json:"origin_status,omitempty"`
}

// OriginObservation accompanies an edge row when the origin has no
// final response status. A 1xx may still be present.
type OriginObservation struct {
	JoinedSource
	Status *int `json:"status"`
}

func precision(s string) string {
	if len(s) == 17 && s[16] == 'Z' && s[13] == ':' {
		return "minute"
	}
	if i := strings.IndexAny(s, ".,"); i >= 0 {
		n := 0
		for _, c := range s[i+1:] {
			if c < '0' || c > '9' {
				break
			}
			n++
		}
		switch {
		case n > 6:
			return "nanosecond"
		case n > 3:
			return "microsecond"
		case n > 0:
			return "millisecond"
		}
	}
	return "second"
}

func action(s string) string {
	switch strings.ToLower(s) {
	case "block", "blocked", "deny", "denied", "drop":
		return "block"
	case "allow", "allowed", "pass":
		return "allow"
	case "challenge", "jschallenge", "managedchallenge":
		return "challenge"
	}
	return ""
}

func identifier(m fields) (string, string) {
	// Keep identifier namespaces distinct. A trace may have additional
	// fields that change at each hop. Only a single Root is comparable.
	kind, value := "ray", m.get("RayID", "cf_ray", "http_cf_ray", "cs(cf-ray)")
	if value != "" {
		value, _, _ = strings.Cut(value, "-")
	} else if trace := m.get("trace_id", "http_x_amzn_trace_id", "cs(x-amzn-trace-id)"); trace != "" {
		kind = "trace"
		for _, part := range strings.Split(trace, ";") {
			if root, ok := strings.CutPrefix(strings.TrimSpace(part), "Root="); ok {
				if value != "" || root == "" {
					return "", ""
				}
				value = root
			}
		}
	} else {
		kind, value = "request", m.get("request_id", "http_x_request_id", "cs(x-request-id)", "http.request.id")
	}
	if len(value) == 0 || len(value) > 128 || strings.ContainsAny(value, " \t\n\r") {
		return "", ""
	}
	return kind, value
}

func (r *Request) ObservedPeer() string {
	if r.Peer != "" {
		return r.Peer
	}
	return r.IP
}
func (r *Request) AtEdge() bool {
	switch r.Point {
	case "edge", "waf", "alb", "cloudfront", "aws-elb", "haproxy", "iis-httperr", "cdn", "load_balancer", "load-balancer",
		"gcp-lb", "azure-front-door", "azure-cdn", "azure-app-gateway":
		return true
	}
	return false
}
func (r *Request) AtOrigin() bool {
	return r.Point == "iis" || r.Point == "origin" || r.Point == "application"
}

// ResponseStatus is the result used for behavior checks at this point.
// A verified pair may supply an explicit upstream result for an incomplete
// origin row. The recorded status and coverage of each row stay unchanged.
func (r *Request) ResponseStatus() int {
	if r.Status < 200 && r.Edge != nil && r.AtOrigin() && r.Edge.OriginStatus >= 200 {
		return r.Edge.OriginStatus
	}
	return r.Status
}

func (r *Request) Origin() int {
	if r.AtOrigin() {
		if status := r.ResponseStatus(); status >= 200 {
			return status
		}
	}
	if r.OriginStatus >= 200 {
		return r.OriginStatus
	}
	return 0
}

type Selection struct {
	SeparateFiles bool           `json:"-"`
	ConfigSHA     string         `json:"config_sha256,omitempty"`
	KeywordSHA    string         `json:"keyword_sha256,omitempty"`
	AllowSHA      string         `json:"allow_sha256,omitempty"`
	WatchSHA      string         `json:"watch_sha256,omitempty"`
	IPWatchSHA    string         `json:"ip_watch_sha256,omitempty"`
	Memory        int64          `json:"memory_limit_bytes,omitempty"`
	Since         *time.Time     `json:"since,omitempty"`
	Until         *time.Time     `json:"until,omitempty"`
	Apps          []string       `json:"apps,omitempty"`
	Trusted       []netip.Prefix `json:"trusted_proxies,omitempty"`
	Format        string         `json:"format,omitempty"`
}

func (s Selection) accepts(r *Request) bool {
	return (s.Since == nil || !r.Time.Before(*s.Since)) && (s.Until == nil || r.Time.Before(*s.Until)) &&
		(len(s.Apps) == 0 || slices.Contains(s.Apps, r.Host))
}

func (s Selection) trusted(a netip.Addr) bool {
	for _, p := range s.Trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// A malformed hop on the trusted side invalidates the chain. Never skip
// it to reach a user-controlled prefix farther to the left.
func (s Selection) resolve(r *Request) bool {
	if len(s.Trusted) == 0 || r.Forwarded == "" {
		return true
	}
	peer, err := netip.ParseAddr(r.IP)
	if err != nil || !s.trusted(peer.Unmap()) {
		return true
	}
	chain := r.Forwarded
	for n := 0; n < 64; n++ {
		i := strings.LastIndexByte(chain, ',')
		hop, err := netip.ParseAddr(strings.TrimSpace(chain[i+1:]))
		if err != nil || hop.Zone() != "" {
			return false
		}
		if !s.trusted(hop.Unmap()) {
			r.Peer, r.IP = r.IP, hop.Unmap().String()
			return true
		}
		if i < 0 {
			break
		}
		chain = chain[:i]
	}
	return false
}
