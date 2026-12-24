package triage

import (
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lucidbit/argus-scan/internal/detect"
	"github.com/lucidbit/argus-scan/internal/exploits"
	"github.com/lucidbit/argus-scan/internal/frameworks"
	"github.com/lucidbit/argus-scan/internal/logs"
	"github.com/lucidbit/argus-scan/internal/safe"
)

// RequestHit is a single-row decision before visit-level deduplication.
type RequestHit struct{ ID, Level string }

// RequestObserver borrows the immutable row and its hits for this call only.
type RequestObserver func(*logs.Request, []RequestHit) error

type activity struct {
	hits                                            []RequestHit
	historical                                      bool
	maxRoutes                                       int
	routine                                         routineContext
	nextDay                                         time.Time
	phase                                           bool
	contradiction                                   bool
	incident                                        Incident
	artex                                           *Check
	artexStrength                                   int
	exploits                                        map[string]*exploitState
	exploitOrder                                    []string
	rules                                           map[string]Check
	limited                                         bool
	rate, errors, failed, manyFailed, misses, send  ticks
	paths, refused, families                        recent
	agents, forwarded, missing, accounts, functions set
	api, downloads, git, js, searches               set
	attackKinds, recon, tasks, retries              set
	refined                                         bool
	byPath                                          map[key]*routeState
	authFailures, xffCount, assets, accountCalls    int
	accountRefusals                                 int
	lastAuth, lastAttack, lastMiss                  time.Time
	lastFailed                                      *Record
	lastShort                                       *Record
	lastMarker, signup, account, lastJS             *Record
	lastAttackRecord                                *Record
	lastGap                                         time.Duration
	rhythm                                          int
}

type loginState struct {
	failures, posts ticks
	prior, sample   *Record
}

type routeState struct {
	login                         *loginState
	methods                       methodWindow
	ids, pages, scripts, variants set
	failed                        *Record
	failedTarget                  key
}

var getKey = id("GET")

func methodKey(method string) key {
	if method == "GET" {
		return getKey
	}
	return id(method)
}

func (v *activity) route(k key) *routeState {
	if v.byPath == nil {
		v.byPath = map[key]*routeState{}
	}
	if x := v.byPath[k]; x != nil {
		return x
	}
	if len(v.byPath) >= v.maxRoutes {
		v.limited = true
		return nil
	}
	x := &routeState{}
	v.byPath[k] = x
	return x
}

func (v *activity) requestCheck(name, level, reason string, r *logs.Request, prior *Record) {
	if v.hits != nil {
		v.hits = append(v.hits, RequestHit{name, level})
	}
	v.check(name, level, reason, r, prior)
}

func (v *activity) check(name, level, reason string, r *logs.Request, prior *Record) {
	if old := v.rules[name]; priority(old.Priority) >= priority(level) {
		return
	}
	if v.rules == nil {
		v.rules = map[string]Check{}
	}
	v.rules[name] = Check{name, level, reason, record(r), prior}
}

// Format the configured threshold once per level, even on long visits.
func (v *activity) threshold(name, level string, n int, unit, detail string, r *logs.Request) {
	if priority(v.rules[name].Priority) >= priority(level) {
		return
	}
	if n != 1 && unit != "MB" {
		unit += "s"
	}
	v.check(name, level, "At least "+strconv.Itoa(n)+" "+unit+" "+detail, r, nil)
}

// Add receives a chronological segment, possibly one of many for the
// same visit. Counters and rolling windows survive segment boundaries.
func (a *Analyzer) Add(rows []logs.Request, observations []detect.Observation) {
	_ = a.Observe(rows, observations, nil)
}

// Observe forwards every eligible logical request, including unflagged visits.
func (a *Analyzer) Observe(rows []logs.Request, observations []detect.Observation, cb RequestObserver) error {
	if a.visit == nil {
		r := &rows[0]
		a.visit = &activity{
			maxRoutes: a.options.Config.MaxRoutes,
			incident: Incident{IP: field(r.IP, 100), Application: field(r.Host, 255),
				Point: field(r.Point, 40), First: r.Time, Responses: map[string]int{}},
		}
	}
	for i := range rows {
		if cb != nil {
			if a.visit.hits == nil {
				a.visit.hits = []RequestHit{}
			}
			a.visit.hits = a.visit.hits[:0]
		} else {
			a.visit.hits = nil
		}
		a.observe(a.visit, &rows[i], observations[i])
		if cb != nil {
			if err := cb(&rows[i], a.visit.hits); err != nil {
				return err
			}
		}
	}
	return nil
}

func (a *Analyzer) observe(v *activity, r *logs.Request, o detect.Observation) {
	v.incident.Requests++
	v.incident.Last = r.Time
	if r.Origin() > 0 {
		v.incident.OriginResponses++
	}
	if r.EdgeAction == "block" {
		v.incident.Blocked++
		if r.Origin() > 0 {
			v.contradiction = true
			a.limited("conflicting edge and origin outcomes")
		}
	}
	if r.CatchAll {
		a.report.CatchAll++
	}
	info := a.describe(r.Path)
	k := info.key
	uri := r.URI()
	status := r.ResponseStatus()
	refused := status == 401 || status == 403 || status == 405 || status == 429
	failed := status >= 400 && status <= 599
	ok := outcome(r) == "2xx"
	if m := a.options.Watch.match(r.IP, r.Time); m != "" {
		reason := "The logged address matched a local watch network on this date."
		if m == high {
			reason = "The logged address matched an exact local indicator on this date."
		}
		v.requestCheck("IOC", m, reason, r, nil)
	}
	// A visit is bound to one client. Check a historical address once per
	// UTC day, including visits that cross a validity boundary.
	if !r.Time.Before(v.nextDay) {
		v.nextDay = r.Time.Truncate(24 * time.Hour).Add(24 * time.Hour)
		v.historical = a.options.Watch.historicalMatch(r.IP, r.Time)
		if v.historical {
			v.check("HISTORICAL-IP", medium, "The client address appears in the dated IRTEX 0.2.0-alpha snapshot for this UTC day. Shared or reassigned addresses can match. Verify independent evidence.", r, nil)
		}
	}
	if v.historical && v.hits != nil {
		v.hits = append(v.hits, RequestHit{"HISTORICAL-IP", medium})
	}
	if w := a.options.Keyword; w != "" && (strings.Contains(strings.ToLower(uri), w) || strings.Contains(strings.ToLower(r.Agent), w) || strings.Contains(strings.ToLower(r.Referer), w)) {
		v.requestCheck("KEYWORD", medium, "An operator-supplied search term matched a request field.", r, nil)
	}

	cfg := a.options.Config
	if v.rate.hit(r.Time, cfg.Burst, time.Minute) {
		v.threshold("HIGH-RATE", medium, cfg.Burst, "request", "in one minute.", r)
	} else if v.rate.full(r.Time, cfg.Rate, time.Minute) {
		v.threshold("HIGH-RATE", low, cfg.Rate, "request", "in one minute.", r)
	}
	manyPaths := v.paths.hit(r.Time, k, 100, time.Minute)
	if status >= 400 && status < 500 {
		v.errors.hit(r.Time, 50, time.Minute)
	}
	if manyPaths && v.errors.full(r.Time, 50, time.Minute) {
		v.check("SCAN-BURST", medium, "At least 100 paths and 50 client errors in the same minute.", r, nil)
	}
	if refused && v.refused.hit(r.Time, k, 20, 5*time.Minute) {
		v.check("REFUSED-SWEEP", medium, "At least 20 distinct paths refused within five minutes.", r, nil)
	}
	if status == 404 {
		if v.missing.add(r.Path, 100) {
			v.check("RECON-404", medium, "At least 100 distinct paths returned 404.", r, nil)
		} else if len(v.missing) >= 20 {
			v.check("RECON-404", low, "At least 20 distinct paths returned 404.", r, nil)
		}
		if v.misses.hit(r.Time, 10, 10*time.Minute) {
			v.lastMiss = v.misses.times[v.misses.next]
		}
	}
	if r.Client() != "-" && v.agents.add(r.Agent, 10) {
		v.check("UA-ROTATION", medium, "At least ten User-Agent values in this visit.", r, nil)
	}
	if o.ClientType != "browser" && o.ClientType != "empty" && o.ClientType != "other" && v.families.hit(r.Time, id(o.Family), 3, time.Minute) {
		v.check("UA-FAMILIES", medium, "Three distinct non-browser client families in one minute.", r, nil)
	}
	if r.Forwarded != "" && r.Peer == "" && v.rules["XFF-ROTATION"].ID == "" {
		// Diversity can recover after early repetitions. Track the actual
		// numerator past the 20-value threshold, with a hard visit budget.
		const maxForwarded = 1024
		v.xffCount++
		if len(v.forwarded) < maxForwarded {
			v.forwarded.add(r.Forwarded, maxForwarded)
		} else if _, seen := v.forwarded[id(r.Forwarded)]; !seen {
			a.limited("forwarded header diversity")
		}
		if len(v.forwarded) >= 20 && len(v.forwarded)*5 >= v.xffCount*4 {
			v.check("XFF-ROTATION", medium, "At least 20 distinct forwarded header values from one peer. Check proxy configuration before using them.", r, nil)
		}
	}
	if r.Method != "" {
		// A GET alone cannot start a five-method sweep. Track it too for
		// repeated paths, up to the per-visit route budget.
		if state := v.route(k); state != nil {
			if r.Precision == "minute" {
				a.limited("sub-minute timing")
			} else if state.methods.sweep(r.Time, methodKey(r.Method)) {
				v.check("METHOD-SWEEP", medium, "Five HTTP methods on one path in ten seconds.", r, nil)
			}
			if failed {
				before := record(r)
				state.failed = &before
				state.failedTarget = id(uri)
			} else if ok && state.failed != nil && r.Time.Sub(state.failed.Time) <= 2*time.Minute && (state.failed.Method != r.Method || state.failedTarget != id(uri)) {
				if v.retries.add(r.Path, 3) {
					v.check("ADAPTIVE-RETRY", high, "Three paths changed method or parameters after an error and returned 2xx within two minutes.", r, state.failed)
				}
				state.failed = nil
			}
		}
	}
	a.collection(v, r, o, info, ok)
	a.authentication(v, r, o, info, ok)
	a.signals(v, r, o, info, uri, ok)
	recent := func(t time.Time) bool { return !t.IsZero() && r.Time.Sub(t) <= 10*time.Minute }
	if recent(v.lastMiss) && recent(v.lastAuth) && recent(v.lastAttack) {
		v.check("MULTI-STAGE", high, "Ten missing responses, a suspicious request and authentication activity within ten minutes.", r, nil)
	}
}

var pageNumber = regexp.MustCompile(`(?i)(?:^|&)(?:page|offset|skip|start|pageno|page_number)=([0-9]+)(?:&|$)`)
var searchTerm = regexp.MustCompile(`(?i)(?:^|&)(?:q|query|search|term|filter|keyword)=[^&]*(?:id_rsa|openssh|deploy[-_ ]?key|password|passwd|api[-_ ]?key|access[-_ ]?token|private[-_ ]?key|secret|credential|bearer|token|ssh[-_ ]?key)`)
var document = regexp.MustCompile(`\.(?:pdf|jsonl?|csv|xlsx?|docx?|pptx?|sql|bak|zip|7z|gz|tar|rar|parquet|xml|db)$`)
var script = regexp.MustCompile(`\.(?:php[0-9]?|aspx?|jsp|phtml|ashx|cfm)$`)
var outbound = regexp.MustCompile(`(?:^|[/_.-])(?:send|notify|notification|mail|message|email|sms)(?:s|$|[/_.-])`)

func (a *Analyzer) collection(v *activity, r *logs.Request, o detect.Observation, info *pathInfo, ok bool) {
	path, k, cfg := info.lower, info.key, a.options.Config
	if body(r) && !r.CatchAll {
		v.incident.Bytes += min(r.Size, math.MaxInt64-v.incident.Bytes)
		if v.incident.Bytes >= int64(cfg.VolumeMB)*1_000_000 {
			v.threshold("EXFIL-VOLUME", medium, cfg.VolumeMB, "MB", "of observed non-default 2xx responses.", r)
		}
		if r.Size >= 10_000_000 {
			v.requestCheck("BIG-RESPONSE", medium, "A 2xx response reached 10 MB.", r, nil)
		}
		if r.Size >= 1_000_000 {
			if route := a.baseline.routes[routeKey{id(r.Scope), k}]; route != nil && route.small >= 3 && r.Size >= 20*route.largestSmall {
				v.requestCheck("LARGE-ANSWER", high, "Response at least 20 times larger than three or more sub-megabyte responses on this path.", r, nil)
			}
		}
	}
	api := info.api
	if prefix, num, yes := numericPath(r.Path); yes && (api || strings.Contains(path, "/users/") || strings.Contains(path, "/accounts/") || strings.Contains(path, "/orders/")) {
		if state := v.route(id(prefix + "/#")); state != nil && state.ids.add(r.Path[len(prefix)+1:], 50) {
			v.check("SEQ-ENUM", medium, "At least 50 distinct numeric identifiers on one route.", r, nil)
		}
		if r.Method == "GET" {
			context := len(o.Kinds) > 0 || o.Marker || o.ClientType == "attack-tool" || o.ClientType == "ai-agent" ||
				a.testLabel(r.Agent) || v.rules["IOC"].ID != "" || v.rules["HISTORICAL-IP"].ID != "" || v.rules["KEYWORD"].ID != ""
			a.rotation.add(r, "DISTRIBUTED-ENUM", prefix, num, context)
		}
	}
	if r.Query != "" && strings.Contains(r.Query, "=") {
		if match := pageNumber.FindStringSubmatch(r.Query); match != nil {
			if s := v.route(k); s != nil && s.pages.add(match[1], 50) {
				v.check("PAGINATION-SCRAPE", medium, "At least 50 distinct page or offset values on one list.", r, nil)
			}
		}
		if searchTerm.MatchString(safe.Decode(r.Query, true)) && v.searches.add(r.Query, 5) {
			v.check("SECRET-HUNT", high, "Five distinct searches for secret-related terms through an application.", r, nil)
		}
	}
	if !ok {
		return
	}
	if api && v.api.add(r.URI(), cfg.APITargets) {
		v.threshold("API-HARVEST", medium, cfg.APITargets, "distinct API target", "returned 2xx.", r)
	}
	if info.is(isDocument) && v.downloads.add(path, cfg.BulkDownloads) {
		v.threshold("BULK-DOWNLOAD", medium, cfg.BulkDownloads, "distinct file", "returned 2xx across documents, data files and archives.", r)
	}
	if strings.Contains(path, "/.git/") && v.git.add(path, 3) {
		v.check("GIT-DUMP", high, "At least three version-control paths returned 2xx.", r, nil)
	}
	if strings.HasSuffix(path, ".js") && len(v.js) < 30 && v.js.add(path, 30) {
		e := record(r)
		v.lastJS = &e
	}
	if hasSuffix(path, ".png", ".webp", ".gif", ".jpg", ".css", ".svg") {
		v.assets++
	}
	if r.Method == "POST" && outbound.MatchString(path) && v.send.hit(r.Time, 20, time.Hour) {
		v.check("MASS-SEND", high, "Twenty 2xx POSTs to messaging functions within an hour.", r, nil)
	}
}

func hasSuffix(s string, values ...string) bool {
	for _, suffix := range values {
		if strings.HasSuffix(s, suffix) {
			return true
		}
	}
	return false
}

// Match the endpoint. Parent directories like /login/ and /auth/
// also contain status, refresh and logout operations.
var loginRoute = regexp.MustCompile(`(?:(?:^|[/_.-])(?:log[-_]?in|sign[-_]?in)(?:\.(?:php[0-9]?|aspx?|ashx|jsp|do|action|json|html?|cgi))?|/(?:auth|session))/?$`)

func (a *Analyzer) authentication(v *activity, r *logs.Request, o detect.Observation, info *pathInfo, ok bool) {
	path, login := info.lower, info.login
	submission := login && r.Method == "POST"
	v.routine.observe(r, o, path, login, v.incident.Requests)
	if submission || len(o.Kinds) > 0 {
		v.phase = true
		if r.Origin() >= 200 && r.Origin() < 400 && !r.CatchAll && r.EdgeAction != "block" && v.incident.PhaseEvidence == nil {
			e := record(r)
			v.incident.PhaseEvidence = &e
		}
	}
	status := r.ResponseStatus()
	failure := status == 401 || login && (status == 403 || status == 429)
	if failure && submission && r.Client() != "-" && o.ClientType != "browser" {
		a.rotation.add(r, "DISTRIBUTED-AUTH", r.Path+"\x00"+r.Agent, 0, true)
	}
	if failure {
		v.authFailures++
		if r.User != "" {
			v.accounts.add(r.User, 5)
		}
		cfg := a.options.Config
		if v.manyFailed.hit(r.Time, cfg.HighRefusals, time.Hour) || v.authFailures >= 100 {
			v.threshold("AUTH-FAIL", high, cfg.HighRefusals, "authentication refusal", "in an hour or 100 in this visit.", r)
		} else if v.failed.hit(r.Time, cfg.Refusals, time.Hour) || len(v.accounts) >= 5 {
			v.threshold("AUTH-FAIL", medium, cfg.Refusals, "refusal", "in an hour or five logged account names.", r)
		}
		if r.Precision == "minute" {
			v.lastGap, v.rhythm = 0, 0
		} else if v.lastFailed != nil && v.lastFailed.Precision != "minute" {
			gap := r.Time.Sub(v.lastFailed.Time)
			if gap >= time.Second && gap <= time.Minute && gap == v.lastGap {
				v.rhythm++
			} else {
				v.rhythm = 1
			}
			v.lastGap = gap
			if v.rhythm >= 9 {
				v.check("SPRAY-RHYTHM", medium, "Ten authentication refusals at a regular interval. Automated polling can look similar.", r, v.lastFailed)
			}
		}
		e := record(r)
		v.lastFailed = &e
	}
	if submission || r.User != "" {
		v.lastAuth = r.Time
	}
	if submission {
		state := v.route(id(r.Path))
		if state != nil {
			if state.login == nil {
				state.login = &loginState{}
			}
			auth := state.login
			if failure {
				auth.failures.hit(r.Time, 3, 10*time.Minute)
				auth.prior = v.lastFailed
			}
			if ok && auth.prior != nil && auth.failures.full(r.Time, 3, 10*time.Minute) {
				v.check("LOGIN-AFTER-FAIL", high, "A login route returned 2xx within ten minutes of repeated refusals. Verify authentication separately.", r, auth.prior)
				auth.failures = ticks{}
				auth.prior = nil
			}
			if n := a.options.Config.LoginPosts; auth.posts.hit(r.Time, n, 10*time.Minute) {
				v.threshold("LOGIN-REPEAT", medium, n, "login submission", "in ten minutes. Check authentication events even when the service responds with 200 on failure.", r)
				if auth.sample != nil && r.Time.Sub(auth.sample.Time) <= 10*time.Minute && outcome(r) == "redirect" {
					v.check("LOGIN-CHANGE", high, "Repeated login submissions changed from 2xx to a redirect. Confirm the actual result with the identity provider.", r, auth.sample)
				}
			}
			if ok {
				sample := record(r)
				auth.sample = &sample
			}
		}
	}
	if o.Account != "" {
		v.accountCalls++
		v.functions.add(o.Account, 2)
		if o.Account == "sign up" && ok {
			e := record(r)
			v.signup = &e
		}
		if status == 401 || status == 403 || status == 429 {
			v.accountRefusals++
		}
		if v.accountCalls >= 5 && len(v.functions) >= 2 && v.accountRefusals >= 3 {
			v.check("ACCOUNT-ABUSE", medium, "Five or more requests to multiple account or coupon functions included at least three refusals.", r, nil)
		}
	}
	if ok && r.User != "" && v.account == nil {
		e := record(r)
		v.account = &e
	}
}

var taskContext = regexp.MustCompile(`artex|probe|canary|loot|proof|/zz-|intent`)
var declaredTest = regexp.MustCompile(`(?i)(?:\bartex\b|pentest[- /]|authorized (?:security|test|pentest)|security[- ]research|cairn[- /]|(?:^|[ /])norma/)`)
var recon = regexp.MustCompile(`(?i)(?:/(?:swagger|openapi|api-docs|graphql|actuator|\.well-known|_profiler|phpinfo|server-status|\.ds_store|web-inf|\.git)(?:[/.]|$)|\.js\.map$|/artex[-_])`)
var delay = regexp.MustCompile(`(?i)(?:sleep\(\s*|delay\s+['"]?0{1,2}:0{1,2}:)([0-9]{1,2})\b`)
var shortName = regexp.MustCompile(`(?i)~[1-9](?:\.|[/\*]|$)`)
var numberedUpload = regexp.MustCompile(`(?i)/(?:upload[s]?|temp|tmp|files)/.*\.(?:jsp|aspx?|phtml|php[0-9]?|ashx|phar)$`)

func (a *Analyzer) signals(v *activity, r *logs.Request, o detect.Observation, info *pathInfo, uri string, ok bool) {
	path := info.lower
	// A shared client needs independent evidence on this very request.
	// Another client may be using the same address during the visit.
	m := o.ARTEX
	eligible := m != nil && (m.Strength != frameworks.SharedClient || len(o.Kinds) > 0)
	if eligible && v.hits != nil {
		v.hits = append(v.hits, RequestHit{ARTEXUA, low})
	}
	if eligible && m.Strength > v.artexStrength {
		e := record(r)
		e.UserAgent = m.Token
		reason := "Matched " + m.What + ". Client labels can be imitated."
		if m.Strength == frameworks.SharedClient {
			reason = "A suspicious request carried the Norma client label. ARTEX and other software use Norma."
		}
		v.artex = &Check{ID: ARTEXUA, Priority: low, Reason: reason, Evidence: e}
		v.artexStrength = m.Strength
	}
	for _, h := range o.Exploits {
		if v.hits != nil {
			v.hits = append(v.hits, RequestHit{h.Signature.Check, h.Level})
		}
		a.exploit(v, r, h)
	}
	if o.ClientType == "attack-tool" {
		v.requestCheck("SCANNER-LABEL", low, "The User-Agent names a scanning tool. Clients can claim arbitrary names. Check authorized assessment schedules.", r, nil)
	}
	marker := o.Marker || o.ClientType == "ai-agent" || a.testLabel(r.Agent)
	if marker && v.lastMarker == nil {
		e := record(r)
		v.lastMarker = &e
	}
	attack := len(o.Kinds) > 0
	if info.recon && v.recon.add(path, 3) {
		v.check("APP-RECON", medium, "Requests for three distinct discovery, configuration or application metadata paths.", r, nil)
	}
	if strings.Contains(path, "~") && shortName.MatchString(path) {
		e := record(r)
		v.lastShort = &e
	}
	status := r.ResponseStatus()
	if status == 206 && v.lastShort != nil && v.lastShort.Where != r.Where() && r.Time.Sub(v.lastShort.Time) <= 10*time.Minute && r.Point == "iis" {
		v.check("IIS2BLEED-SEQ", high, "IIS recorded a short-name request and then a partial response. Check the server logs for context.", r, v.lastShort)
	}
	for _, token := range a.taskIDs(r) {
		context := marker || attack || taskContext.MatchString(path)
		if v.tasks.add(token, 2) || context {
			v.check("INTENT-IDS", medium, "Task-like marker with testing context or multiple distinct task numbers.", r, nil)
		}
		a.rotation.add(r, "SHARED-INTENT", token, 0, context)
	}
	if info.is(isScript) {
		series := scriptSeries.FindStringSubmatch(path)
		if series != nil {
			a.rotation.add(r, "SHARED-SCRIPT", r.Path, 0, ok && (attack || info.is(isUpload) || marker))
			if s := v.route(id(series[1] + "#" + series[2])); ok && s != nil && s.scripts.add(path, 3) {
				v.check("SHELL-SERIES", high, "Three numbered server-side scripts with a common stem returned 2xx. Check deployment history.", r, nil)
			}
		}
		if ok && body(r) {
			b := a.baseline.routes[routeKey{id(r.Scope), id(r.Path)}]
			upload := info.is(isUpload)
			if b.only(id(r.IP)) && (attack || series != nil && r.Query != "" || upload) {
				v.check("ATTACKER-ONLY", high, "A script with unusual request context returned a body only to this address in the supplied logs.", r, nil)
			}
			// The same rarely used script answering several addresses can
			// be one web shell used from several places. Scanners attack
			// rarely used pages too, so elsewhere than an upload folder the
			// requests must run commands and the script must have answered
			// nobody else.
			if b.rare() && (upload || slices.Contains(o.Kinds, "cmd-injection")) {
				if g := a.rotation.addDaily(r, "SHARED-SHELL", r.Path, true); g != nil && !upload {
					g.only = b.clients
				}
			}
		}
	}
	if info.is(isUpload) {
		level := medium
		if ok && r.Query != "" {
			level = high
		}
		v.requestCheck("UPLOAD-SCRIPT", level, "A request targeted a server script in an upload or temporary directory.", r, nil)
	}
	if !attack {
		return
	}
	v.lastAttack = r.Time
	v.incident.Matched++
	v.incident.Responses[outcome(r)]++
	if v.lastAttackRecord == nil {
		e := record(r)
		v.lastAttackRecord = &e
	}
	// Describe the response at the observation point. Only the separate
	// priority decision uses evidence that an origin server responded.
	level := low
	var response string
	switch {
	case r.CatchAll:
		response = "The response resembles the site's default page."
	case status < 200:
		level = medium
		response = "The response status is unknown."
	default:
		response = "The recorded status was " + strconv.Itoa(status) + "."
		if status != r.Status {
			response = "The matched edge recorded upstream status " + strconv.Itoa(status) + "."
		}
		if ok && body(r) {
			level = high
			response += " The log records response body bytes."
		} else if ok || status >= 500 {
			level = medium
		}
	}
	// A named exploit check replaces the generic known-exploit check for
	// the request it explains.
	named := slices.ContainsFunc(o.Exploits, func(h exploits.Hit) bool { return h.Level == exploits.Exploit })
	for _, kind := range o.Kinds {
		v.attackKinds.add(kind, 3)
		if kind == "exploit" && named {
			continue
		}
		v.requestCheck("REQUEST-"+strings.ToUpper(kind), level, "Request pattern matched "+kind+". "+response, r, nil)
		if kind == "sqli" && r.DurationMS > 0 {
			if m := delay.FindStringSubmatch(safe.Decode(uri, true)); m != nil {
				n, _ := strconv.ParseInt(m[1], 10, 64)
				if n >= 2 && n*1000 <= r.DurationMS && r.DurationMS <= n*1000+3000 {
					v.requestCheck("SQLI-TIME", high, "Logged request duration was consistent with a delay marker. Check backend timings.", r, nil)
				}
			}
		}
	}
	if r.Query != "" && r.Client() != "-" && len(r.Query) >= 12 {
		a.rotation.add(r, "SHARED-PROBE", r.Method+"\x00"+uri+"\x00"+r.Agent, 0, true)
	}
	// A specific payload sent from several addresses, whatever their
	// labels. Short, payload-free or public payloads are too common to link.
	if len(uri) >= 24 && (r.Query != "" || strings.Contains(r.Path, "%")) && specificPayload(r.Path, r.Query) {
		a.rotation.addDaily(r, "SHARED-ATTACK", r.Method+"\x00"+uri, ok && body(r))
	}
	if state := v.route(id(r.Path)); state != nil && state.variants.add(uri, 5) {
		v.refined = true
	}
	if v.incident.Matched >= 15 && len(v.attackKinds) >= 3 && v.refined {
		v.check("AGENTIC-PATTERN", high, "At least 15 matching requests, three pattern families and five variants on one path. Automation is possible.", r, nil)
	}
}

// An explicit edge block takes precedence over rate and authentication signals.
func (v *activity) investigationPriority(routine string) (string, string) {
	item := &v.incident
	switch {
	case v.contradiction:
		return medium, "Recorded edge action conflicts with an origin response. Verify the source fields."
	case item.Blocked == item.Requests:
		return low, "Every request was blocked at the edge."
	case len(v.rules) == 0 && v.artex != nil:
		return low, "Only the client label matched. Check the authorized test schedule."
	case v.strongestSuccess() != nil:
		x := v.strongestSuccess()
		item.PhaseEvidence = &x.evidence
		reason := "A " + x.hit.Label() + " received " + strconv.Itoa(x.status) + " from the origin, a " + x.outcome + " success. " + x.hit.Signature.SuccessNote + " Verify on the server."
		if x.hit.Level == exploits.Probe {
			reason = "A " + x.hit.Label() + " received " + strconv.Itoa(x.status) + " from the origin, so the server may be vulnerable. Verify the patch level."
		}
		return high, reason
	case item.PhaseEvidence != nil:
		return high, "An authentication or matching request received a non-default 2xx or 3xx origin response. Verify the application outcome."
	case v.allRejected() != nil:
		x := v.allRejected()
		return low, "The origin answered every " + x.hit.Signature.Name + " request as an updated server does. " + x.hit.Signature.RejectedNote + " Verify the update on the server."
	case v.phase:
		return medium, "No qualifying origin response was established for the authentication or matching requests."
	case routine != "":
		return low, routine
	case v.routine.singleMedia && !v.limited && v.onlyChecks("BIG-RESPONSE", "EXFIL-VOLUME"):
		return low, "A single browser request for a media file accounts for the volume. Verify the expected size and access policy."
	}
	// Checks are sorted by severity, time and ID. Only a qualifying
	// response on the cited behavior can raise its priority to high.
	var followUp string
	for i := range item.Checks {
		c := &item.Checks[i]
		e := &c.Evidence
		switch c.ID {
		case "ADAPTIVE-RETRY", "MASS-SEND", "GIT-DUMP", "SHELL-SERIES", "ATTACKER-ONLY", "UPLOAD-SCRIPT", "LARGE-ANSWER":
			if c.Priority == high && e.Outcome == "2xx" && e.OriginStatus >= 200 && e.OriginStatus < 300 && e.EdgeAction != "block" {
				item.PhaseEvidence = e
				return high, c.ID + " has a non-default 2xx origin response on the cited request. Verify the application outcome."
			}
		case "API-HARVEST", "BULK-DOWNLOAD", "EXFIL-VOLUME", "SEQ-ENUM", "PAGINATION-SCRAPE", "ACCOUNT-ABUSE", "AUTH-FAIL":
			if followUp == "" {
				followUp = c.ID
			}
		}
		if followUp == "" && priority(c.Priority) >= priority(high) {
			followUp = c.ID
		}
	}
	if followUp != "" {
		return medium, followUp + " warrants review even without a confirmed application outcome."
	}
	return low, "The matched activity lacks a qualifying authentication or exploit-phase request."
}

func (v *activity) finish() {
	put := func(name, level, why string, example, prior *Record) {
		if example == nil {
			return
		}
		if v.rules == nil {
			v.rules = map[string]Check{}
		}
		if prior != nil && prior.Time.After(example.Time) {
			prior, example = example, prior
		}
		if prior != nil && prior.Where == example.Where {
			prior = nil
		}
		v.rules[name] = Check{name, level, why, *example, prior}
	}
	v.exploitChecks()
	if v.lastJS != nil && v.assets < 5 {
		put("JS-HARVEST", medium, "Thirty distinct JavaScript files returned 2xx with fewer than five supporting image or style requests.", v.lastJS, nil)
	}
	if v.lastAttackRecord != nil {
		level := medium
		if v.incident.Responses["2xx"] > 0 && v.incident.Matched >= 3 {
			level = high
		}
		put("TESTING-MARKER", level, "A testing marker co-occurred with matching requests. The label is self-reported.", v.lastMarker, v.lastAttackRecord)
		put("ATTACKER-SIGNUP", high, "A registration request received 2xx during suspicious activity. Verify creation in account logs.", v.signup, v.lastAttackRecord)
		put("ACCOUNT-CONTEXT", medium, "A 2xx response with a logged account occurred during suspicious activity. Verify whether the requests share a session.", v.account, v.lastAttackRecord)
	}
	if v.incident.Responses["2xx"] >= 3 && len(v.attackKinds) >= 2 && v.incident.Bytes >= 10_000_000 {
		put("RESPONSE-REVIEW", critical, "Several matching requests returned 2xx across different patterns and the visit included substantial response volume.", v.lastAttackRecord, nil)
	}
}

func (a *Analyzer) testLabel(client string) bool {
	if value, ok := a.labels[client]; ok {
		return value
	}
	matched := declaredTest.MatchString(client)
	if len(client) <= 512 {
		if a.labels == nil || len(a.labels) >= 4096 {
			a.labels = map[string]bool{}
		}
		a.labels[strings.Clone(client)] = matched
	}
	return matched
}

// Cache only path facts. Host, status, body, query, user and visit decisions
// are evaluated on every request. Clone short keys to release the input row.
type pathInfo struct {
	key   key
	lower string
	recon bool
	login bool
	api   bool
	// Path facts that only some requests need, evaluated on first use.
	known, facts uint8
}

// Lazily evaluated path facts. Each pattern needs a file extension.
const (
	isDocument uint8 = 1 << iota
	isScript
	isUpload
)

var factPatterns = map[uint8]*regexp.Regexp{isDocument: document, isScript: script, isUpload: numberedUpload}

// is reports a path fact, testing its pattern once per distinct path.
func (p *pathInfo) is(fact uint8) bool {
	if p.known&fact == 0 {
		p.known |= fact
		if strings.Contains(p.lower, ".") && factPatterns[fact].MatchString(p.lower) {
			p.facts |= fact
		}
	}
	return p.facts&fact != 0
}

func (a *Analyzer) describe(raw string) *pathInfo {
	if info, ok := a.pathInfo[raw]; ok {
		return info
	}
	cache := len(raw) <= 256
	if cache {
		raw = strings.Clone(raw)
	}
	path := strings.ToLower(raw)
	// Loading a documentation page also loads its styles, scripts and
	// fonts. Those assets share its prefix but add no independent
	// discovery evidence. Source maps and API schemas remain assessable.
	reconPath := recon.MatchString(path) && !hasSuffix(path,
		".css", ".js", ".mjs", ".png", ".gif", ".jpg", ".jpeg", ".webp", ".svg", ".ico",
		".woff", ".woff2", ".ttf", ".eot", ".otf")
	cfg := a.options.Config
	login := loginRoute.MatchString(path) || slices.Contains(cfg.LoginPaths, path)
	api := strings.Contains(path, "/api/") || strings.Contains(path, "/rest/") || strings.HasPrefix(path, "/v1/") || strings.HasPrefix(path, "/v2/") ||
		slices.ContainsFunc(cfg.APIPrefixes, func(prefix string) bool { return strings.HasPrefix(path, prefix) })
	info := &pathInfo{key: id(raw), lower: path, recon: reconPath, login: login, api: api}
	if cache {
		if a.pathInfo == nil {
			a.pathInfo = make(map[string]*pathInfo)
		}
		if len(a.pathInfo) >= 4096 {
			clear(a.pathInfo)
		}
		a.pathInfo[raw] = info
	}
	return info
}
