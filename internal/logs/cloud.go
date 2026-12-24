package logs

import (
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Cloud services log one record per request as nested JSON. Each layout
// names its own observation point, and only an explicit backend status
// becomes an origin status. Missing fields stay missing.

// cloudRecord reads a GCP Cloud Logging HTTP request entry or an Azure
// diagnostic access log record. An empty format means neither.
func cloudRecord(m fields) (Request, string, bool) {
	switch {
	case m["httpRequest.requestMethod"] != "" || m["httpRequest.requestUrl"] != "":
		r, ok := gcpRecord(m)
		return r, "gcp-http", ok
	case m.get("properties.httpMethod", "properties.requestUri") != "":
		switch strings.ToLower(m.get("category", "Category")) {
		case "frontdooraccesslog":
			r, ok := azureFrontDoor(m, "azure-front-door")
			return r, "azure-front-door", ok
		case "azurecdnaccesslog":
			r, ok := azureFrontDoor(m, "azure-cdn")
			return r, "azure-front-door", ok
		case "applicationgatewayaccesslog":
			r, ok := azureGateway(m)
			return r, "azure-app-gateway", ok
		}
	}
	return Request{}, "", false
}

// urlHost returns the lowercase host of an absolute URL without a default
// port, or an empty string for a relative target.
func urlHost(target string) string {
	u, err := url.Parse(target)
	if err != nil || !u.IsAbs() || u.Host == "" {
		return ""
	}
	host := strings.ToLower(u.Host)
	if h, port, err := net.SplitHostPort(host); err == nil && (port == "443" && u.Scheme == "https" || port == "80" && u.Scheme == "http") {
		host = h
	}
	return host
}

// A GCP external Application Load Balancer logs resource type
// http_load_balancer, and its regional and internal variants end in
// _lb_rule. Other services that log httpRequest, such as Cloud Run, keep a
// generic point with no edge or origin meaning.
func gcpRecord(m fields) (Request, bool) {
	point := "gcp"
	if t := m.get("resource.type"); t == "http_load_balancer" || strings.HasSuffix(t, "_lb_rule") {
		point = "gcp-lb"
	}
	f := fields{
		"timestamp": m.get("timestamp", "receiveTimestamp"), "ip": m.get("httpRequest.remoteIp"),
		"method": m.get("httpRequest.requestMethod"), "url": m.get("httpRequest.requestUrl"),
		"host": urlHost(m.get("httpRequest.requestUrl")), "status": m.get("httpRequest.status"),
		"bytes": m.get("httpRequest.responseSize"), "user_agent": m.get("httpRequest.userAgent"),
		"referer": m.get("httpRequest.referer"), "observation_point": point,
		"duration": strings.TrimSuffix(m.get("httpRequest.latency"), "s"),
	}
	if point == "gcp-lb" {
		// The load balancer says who wrote the status. Only the backend's
		// own response is an origin status.
		details := m.get("jsonPayload.statusDetails")
		if details == "response_sent_by_backend" {
			f["origin_status"] = f["status"]
		}
		// A backend security policy or an edge policy, which Cloud CDN and
		// cached content use, decides the request.
		switch outcome := strings.ToUpper(m.get("jsonPayload.enforcedSecurityPolicy.outcome", "jsonPayload.enforcedEdgeSecurityPolicy.outcome")); {
		case outcome == "DENY" || strings.HasPrefix(details, "denied_by_") && strings.HasSuffix(details, "security_policy"):
			f["edge_action"] = "block"
		case outcome == "ACCEPT":
			f["edge_action"] = "allow"
		}
	}
	r, ok := fromFields(f)
	r.Point = point
	return r, ok
}

// Azure Front Door and Azure CDN log the status they sent to the client.
// A cache miss does not establish what the origin answered.
//
// clientIp comes from the request's X-Forwarded-For header when it has one,
// so the client chooses it. socketIp is the address that connected, and is
// the client here. A different clientIp is kept as the forwarded chain,
// which --trusted-proxies resolves only behind a trusted proxy. Classic
// Front Door logs only clientIp.
func azureFrontDoor(m fields, point string) (Request, bool) {
	target := m.get("properties.requestUri")
	claimed := m.get("properties.clientIp", "properties.clientIP")
	peer := m.get("properties.socketIp", "properties.socketIP")
	if peer == "" {
		peer = claimed
	}
	f := fields{
		"time": m.get("time", "timeGenerated"), "ip": peer,
		"method": m.get("properties.httpMethod"), "url": target,
		"host": strings.ToLower(m.get("properties.hostName")), "status": m.get("properties.httpStatusCode"),
		"bytes": m.get("properties.responseBytes"), "user_agent": m.get("properties.userAgent"),
		"referer": m.get("properties.referer", "properties.referrer"), "observation_point": point,
		"duration": m.get("properties.timeTaken"),
	}
	if f["host"] == "" {
		f["host"] = urlHost(target)
	}
	if claimed != peer {
		f["x_forwarded_for"] = claimed
	}
	r, ok := fromFields(f)
	r.Point = point
	// The tracking reference is the X-Azure-Ref that Front Door sends to the
	// origin. Keep it in its own namespace, as CloudFront's edge ID.
	if id := m.get("properties.trackingReference"); ok && id != "" && len(id) <= 128 && !strings.ContainsAny(id, " \r\n\t") {
		r.IDKind, r.RequestID = point, id
	}
	return r, ok
}

// Application Gateway logs its own status and, separately, the status of
// the backend server it routed to. Version 1 logs timeTaken in whole
// milliseconds, version 2 in seconds.
func azureGateway(m fields) (Request, bool) {
	f := fields{
		"time": m.get("timeStamp", "time", "timeGenerated"), "ip": m.get("properties.clientIP", "properties.clientIp"),
		"method": m.get("properties.httpMethod"), "url": m.get("properties.originalRequestUriWithArgs"),
		"host": strings.ToLower(m.get("properties.originalHost", "properties.host")), "status": m.get("properties.httpStatus"),
		"origin_status": m.get("properties.serverStatus"), "bytes": m.get("properties.sentBytes"),
		"user_agent": m.get("properties.userAgent"), "observation_point": "azure-app-gateway",
	}
	splitTarget := f["url"] == "" && !strings.Contains(m["properties.requestUri"], "?")
	if f["url"] == "" {
		// Version 1 logs the path and the query apart.
		f["url"] = m.get("properties.requestUri")
		if q := m.get("properties.requestQuery"); q != "" && !strings.Contains(f["url"], "?") {
			f["url"] += "?" + q
		}
	}
	if taken := m.get("properties.timeTaken"); strings.Contains(taken, ".") {
		f["duration"] = taken
	} else if ms, err := strconv.ParseUint(taken, 10, 32); err == nil {
		f["duration"] = strconv.FormatFloat(float64(ms)/1000, 'f', 3, 64)
	}
	r, ok := fromFields(f)
	if splitTarget && r.Query == "" {
		r.QueryUnknown = !m.has("properties.requestQuery")
		r.TargetUnknown = true
	}
	r.Point = "azure-app-gateway"
	return r, ok
}
