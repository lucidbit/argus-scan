package detect

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/lucidbit/argus-scan/internal/safe"
)

type Token struct {
	Name     *string `json:"name"`
	Masked   string  `json:"masked"`
	Requests int     `json:"requests"`
	Accepted int     `json:"accepted"`
}

type Leak struct {
	Example
	What   string  `json:"secret"`
	Kind   string  `json:"kind"`
	Attack *string `json:"attack"`
}

// Exposure contains investigation leads inferred from status and byte
// counts. These logs do not include the contents of responses.
type Exposure struct {
	Found     bool           `json:"found"`
	Kinds     []string       `json:"secrets"`
	Leaks     []Leak         `json:"leaks"`
	Tokens    []Token        `json:"secrets_in_urls"`
	SignedIn  map[string]int `json:"signed_in"`
	Tried     map[string]int `json:"sign_ins_refused"`
	Users     []Example      `json:"user_lists"`
	Accounts  []string       `json:"accounts"`
	Large     []Example      `json:"large_answers"`
	Functions map[string]int `json:"account_functions"`
	Sent      int64          `json:"bytes_answered"`
	Statuses  map[int]int    `json:"attack_statuses"`

	SignedOrder   []string `json:"-"`
	TriedOrder    []string `json:"-"`
	FunctionOrder []string `json:"-"`
}

func success(status int) bool {
	switch status {
	case 200, 201, 203, 206:
		return true
	}
	return false
}

// Repeated identical sizes on unrelated paths are often catch-all pages.
func samePage(events []event) map[int64]bool {
	paths := map[int64]map[string]bool{}
	same := map[int64]bool{}
	for _, r := range events {
		if r.CatchAll {
			same[r.Size] = true
		}
		if !success(r.Status) || r.Size <= 0 || same[r.Size] {
			continue
		}
		if paths[r.Size] == nil {
			paths[r.Size] = map[string]bool{}
		}
		paths[r.Size][r.Path] = true
		if len(paths[r.Size]) >= 3 || notFoundProbe.MatchString(r.Path) {
			same[r.Size] = true
		}
	}
	return same
}

type rangeOfSizes struct {
	count    int
	min, max int64
}

func (a rangeOfSizes) usual(size int64) bool {
	return a.count >= 2 && float64(size) >= .9*float64(a.min) && float64(size) <= 1.1*float64(a.max)
}

func fileCategory(s string) category {
	for _, f := range fileCategories {
		if f.pattern.MatchString(s) {
			return f.category
		}
	}
	return category{}
}

func possibleLeak(r *event, usual bool) (category, string) {
	if secretFiles.MatchString(r.Path) || slices.Contains(r.kinds, "sensitive-file") || osFiles.MatchString(safe.Decode(r.Path, false)) {
		return fileCategory(payload(r.Request)), ""
	}
	text := payload(r.Request)
	if osFiles.MatchString(text) {
		if !usual {
			return fileCategory(text), ""
		}
		return category{}, ""
	}
	for _, kind := range r.kinds {
		if c, ok := attackCategories[kind]; ok {
			if usual {
				return category{}, ""
			}
			if kind == "ssrf" && metadata.MatchString(text) {
				c = cloud
			}
			return c, kind
		}
	}
	return category{}, ""
}

type tokenKey struct{ name, value string }

func tokens(r *Request) []tokenKey {
	var out []tokenKey
	queryPairs(r.Query, func(k, v string) {
		if safe.Token(k, v) && !slices.Contains([]string{"undefined", "password", "null"}, strings.ToLower(v)) {
			out = append(out, tokenKey{safe.Text(k), v})
		}
	})
	for _, s := range safe.Tokens(r.Path) {
		if !slices.ContainsFunc(out, func(t tokenKey) bool { return t.value == s }) {
			out = append(out, tokenKey{"", s})
		}
	}
	return out
}

var accountSuffix = regexp.MustCompile(`\.(?:json|xml|keys|gpg|atom)$`)

func accounts(r *Request) (names []string, list bool) {
	match := userPath.FindStringSubmatch(r.Path)
	if match != nil && match[1] != "" {
		name := accountSuffix.ReplaceAllString(safe.Decode(match[1], false), "")
		if accountName.MatchString(name) && !notAccounts[strings.ToLower(name)] {
			names = append(names, safe.Text(name))
		}
	}
	queryPairs(r.Query, func(k, v string) {
		if userParams[strings.ToLower(k)] && accountName.MatchString(v) {
			names = append(names, safe.Text(v))
		}
	})
	return names, match != nil && match[1] == "" && len(names) == 0 && apiPath.MatchString(r.Path)
}

func exposure(events []event) *Exposure {
	x := &Exposure{Kinds: []string{}, Leaks: []Leak{}, Tokens: []Token{}, Users: []Example{}, Accounts: []string{}, Large: []Example{}, Statuses: map[int]int{}}
	same := samePage(events)
	body := func(r *event) bool { return success(r.Status) && r.Size >= 5 && !same[r.Size] }
	usual := map[string]rangeOfSizes{}
	for i := range events {
		r := &events[i]
		if !body(r) || len(r.kinds) > 0 {
			continue
		}
		b := usual[r.Path]
		if b.count == 0 || r.Size < b.min {
			b.min = r.Size
		}
		b.max = max(b.max, r.Size)
		b.count++
		usual[r.Path] = b
	}

	var signed, tried, functions, users counts
	seen := map[string]bool{}
	listed := map[string]bool{}
	byToken := map[tokenKey]int{}
	var big []*event
	for i := range events {
		r := &events[i]
		if success(r.Status) && r.Size > 0 && !r.CatchAll {
			x.Sent += min(r.Size, (1<<63-1)-x.Sent)
		}
		if len(r.kinds) > 0 && r.Status >= 0 {
			x.Statuses[r.Status]++
		}
		if r.User != "" {
			if r.Status == 401 {
				tried.add(safe.Text(r.User))
			} else if success(r.Status) && !r.CatchAll {
				signed.add(safe.Text(r.User))
			}
		}
		for _, key := range tokens(r.Request) {
			index, ok := byToken[key]
			if !ok {
				index = len(x.Tokens)
				byToken[key] = index
				t := Token{Masked: safe.Mask(key.value)}
				if key.name != "" {
					name := key.name
					t.Name = &name
				}
				x.Tokens = append(x.Tokens, t)
			}
			x.Tokens[index].Requests++
			if success(r.Status) {
				x.Tokens[index].Accepted++
			}
		}
		if r.function != "" {
			functions.add(r.function)
		}
		if !body(r) || staticFile.MatchString(r.Path) {
			continue
		}
		if r.Size >= 64<<10 {
			big = append(big, r)
		}
		uri := r.URI()
		if seen[uri] {
			continue
		}
		seen[uri] = true
		cat, kind := possibleLeak(r, usual[r.Path].usual(r.Size))
		if cat.kind != "" {
			leak := Leak{Example: example(r), Kind: cat.kind, What: cat.what}
			if kind != "" {
				leak.Attack = &kind
			}
			x.Leaks = append(x.Leaks, leak)
			if !slices.Contains(x.Kinds, cat.kind) {
				x.Kinds = append(x.Kinds, cat.kind)
			}
			listed[r.Path] = true
		} else if accountFunction(r.Path) == "" {
			names, list := accounts(r.Request)
			for _, name := range names {
				users.add(name)
			}
			if list {
				x.Users = append(x.Users, example(r))
				listed[r.Path] = true
			}
		}
	}
	slices.SortStableFunc(big, func(a, b *event) int { return cmp.Compare(b.Size, a.Size) })
	for _, r := range big {
		if !listed[r.Path] {
			x.Large = append(x.Large, example(r))
			listed[r.Path] = true
		}
		if len(x.Large) == 3 {
			break
		}
	}
	for _, name := range users.keys {
		if signed.values[name] == 0 {
			x.Accounts = append(x.Accounts, name)
		}
	}
	slices.SortStableFunc(x.Tokens, func(a, b Token) int { return b.Requests - a.Requests })
	if len(x.Tokens) > 0 {
		x.Kinds = append(x.Kinds, "URL tokens")
	}
	x.SignedIn, x.SignedOrder = signed.values, signed.ranked()
	x.Tried, x.TriedOrder = tried.values, tried.ranked()
	x.Functions, x.FunctionOrder = functions.values, functions.ranked()
	if x.SignedIn == nil {
		x.SignedIn = map[string]int{}
	}
	if x.Tried == nil {
		x.Tried = map[string]int{}
	}
	if x.Functions == nil {
		x.Functions = map[string]int{}
	}
	x.Found = len(x.Kinds) > 0
	if x.Found {
		clear(x.Statuses)
	}
	return x
}
