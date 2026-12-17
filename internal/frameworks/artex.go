package frameworks

import (
	"regexp"
	"strings"
)

// ARTEXMarker retains only the relevant portion of the User-Agent. The
// strength orders evidence within a visit, independently of threat severity.
type ARTEXMarker struct {
	Token, What string
	Strength    int
}

const (
	SharedClient = iota + 1
	RelatedTool
	ExplicitLabel
)

// The catalog identifies products by prefix. For a default finding, require
// a version and exclude any build suffix and free-form client metadata.
var productVersion = regexp.MustCompile(`^([A-Za-z][A-Za-z-]{0,31}/[vV]?[0-9]{1,6}(?:\.[0-9]{1,6}){0,3})(?:[-+][A-Za-z0-9._+-]+)?(?:$|[ \t(])`)

// ARTEXUserAgent selects reportable evidence from the catalog matches for
// this header. Generic name mentions remain available to the legacy review.
func ARTEXUserAgent(agent string, signs []*Sign) *ARTEXMarker {
	for _, sign := range signs {
		if sign.Name != "ARTEX" || sign.URL || sign.Level == Hint {
			continue
		}
		// The script signature can occur deep inside a browser header.
		// Extract the matched comment itself, never the surrounding text.
		match := sign.pattern.FindString(agent)
		if match == "" {
			continue
		}
		if strings.HasPrefix(match, "(") {
			return &ARTEXMarker{strings.Clone(match), sign.What, RelatedTool}
		}
		version := productVersion.FindStringSubmatch(agent)
		if version == nil {
			continue
		}
		strength := RelatedTool
		product, _, _ := strings.Cut(version[1], "/")
		if sign.Level == Confirmed {
			strength = ExplicitLabel
		} else if strings.EqualFold(product, "norma") {
			strength = SharedClient
		}
		return &ARTEXMarker{strings.Clone(version[1]), sign.What, strength}
	}
	return nil
}
