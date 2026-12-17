package triage

import (
	"slices"
	"strings"
	"time"

	"github.com/lucidbit/argus-scan/internal/detect"
	"github.com/lucidbit/argus-scan/internal/logs"
)

// Collect context over the whole visit, including segment boundaries.
// A routine explanation lowers visit severity while retaining each raw check.
// A later, inconsistent observation withdraws the explanation.
type routineContext struct {
	packages, chunks, browsers, polling, archives bool
	singleMedia                                   bool
	target, agent, parent, user                   key
	last                                          time.Time
	gap                                           time.Duration
}

func (c *routineContext) observe(r *logs.Request, o detect.Observation, path string, login bool, n int) {
	if n == 1 {
		c.packages, c.chunks, c.browsers, c.polling, c.archives = true, true, true, true, true
	}
	if !c.packages && !c.chunks && !c.browsers && !c.polling && !c.archives {
		return
	}
	if login || o.ClientType == "attack-tool" || o.ClientType == "ai-agent" || r.Method != "GET" || r.Query != "" || r.EdgeAction == "block" || r.CatchAll ||
		len(o.Kinds) > 0 || o.Marker || r.Forwarded != "" && r.Peer == "" {
		*c = routineContext{}
		return
	}
	status := r.ResponseStatus()
	good := status == 200 || status == 206
	browser := o.ClientType == "browser"
	c.singleMedia = n == 1 && good && browser && (r.Origin() == 0 || r.Origin() == status) &&
		hasSuffix(path, ".mp4", ".webm", ".mov", ".m4v", ".mp3", ".m4a", ".ogg", ".wav")
	c.packages = c.packages && good && browser && hasSuffix(path, ".msi", ".dmg", ".pkg", ".deb", ".rpm", ".iso", ".apk", ".msix")
	c.chunks = c.chunks && good && browser && strings.HasSuffix(path, ".js") &&
		(strings.Contains(path, "/assets/") || strings.Contains(path, "/static/") || strings.Contains(path, "/dist/"))
	c.browsers = c.browsers && good && browser
	c.polling = c.polling && r.Precision != "minute" && status == 401 && r.Client() != "-"
	c.archives = c.archives && r.Precision != "minute" && good && r.Client() != "-" && hasSuffix(path, ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz")
	if c.browsers || c.polling {
		if n == 1 {
			c.target = id(r.Path)
		} else if c.target != id(r.Path) {
			c.browsers, c.polling = false, false
		}
	}
	if !c.polling && !c.archives {
		return
	}
	if n == 1 {
		c.agent, c.user = id(r.Agent), id(r.User)
		if c.archives {
			c.parent = id(r.Path[:strings.LastIndexByte(r.Path, '/')+1])
		}
	} else {
		gap := r.Time.Sub(c.last)
		if c.agent != id(r.Agent) || c.user != id(r.User) || gap < time.Second || n > 2 && gap != c.gap {
			c.polling, c.archives = false, false
		}
		c.gap = gap
		if c.archives && c.parent != id(r.Path[:strings.LastIndexByte(r.Path, '/')+1]) {
			c.archives = false
		}
	}
	c.last = r.Time
}

func (v *activity) onlyChecks(ids ...string) bool {
	for id := range v.rules {
		if !slices.Contains(ids, id) {
			return false
		}
	}
	return true
}

func (c *routineContext) explanation(v *activity) string {
	// Any other rule (including a local keyword or historical address)
	// supplies evidence outside the proposed routine explanation.
	if v.limited || v.phase || v.rules["HIGH-RATE"].Priority == medium {
		return ""
	}
	switch {
	case c.packages && v.incident.Requests == 1 && v.onlyChecks("BIG-RESPONSE", "EXFIL-VOLUME"):
		return "One browser download of a software package accounts for the volume. Verify the published file."
	case c.chunks && v.onlyChecks("JS-HARVEST", "HIGH-RATE"):
		return "Only browser requests for static JavaScript assets were observed. Check the application bundle."
	case c.browsers && v.rules["UA-ROTATION"].ID != "" && v.onlyChecks("UA-ROTATION", "HIGH-RATE"):
		return "Browser variations on one successful read-only path are consistent with a shared address."
	case c.polling && v.rhythm >= 9 && v.onlyChecks("AUTH-FAIL", "SPRAY-RHYTHM", "HIGH-RATE"):
		return "Regular 401 responses on a single non-login GET with an unchanged client are consistent with service polling. Verify the service account."
	case c.archives && v.incident.Requests >= 3 && c.gap >= 10*time.Second && v.onlyChecks("BIG-RESPONSE", "EXFIL-VOLUME"):
		return "Regular archive downloads from one directory may be a scheduled job. Confirm the transfer with the data owner."
	}
	return ""
}
