// Package frameworks loads the source-referenced markers embedded in the CLI.
package frameworks

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/lucidbit/argus-scan/internal/prefilter"
	"io"
	"io/fs"
	"regexp"
	"strings"
)

//go:embed catalog/*/evidence.json
var embedded embed.FS

const (
	Confirmed = "confirmed"
	Likely    = "likely"
	Hint      = "hint"
)

func Strength(level string) int {
	switch level {
	case Confirmed:
		return 0
	case Likely:
		return 1
	default:
		return 2
	}
}

type Sign struct {
	Name, Level, What, Plain string
	URL                      bool
	pattern                  *regexp.Regexp
	filter                   prefilter.Filter
}

type Family struct {
	Name    string
	Sources []string
	Signs   []*Sign
}

type Catalog []Family

type spec struct {
	Starts   []string `json:"starts_with"`
	Contains []string `json:"contains"`
	Regex    string   `json:"regex"`
	What     string   `json:"what"`
	Plain    string   `json:"plain"`
	Level    string   `json:"level"`
}

func strict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}

func (f *Family) add(raw json.RawMessage, uri bool) error {
	if len(raw) == 0 {
		return nil
	}
	var specs []spec
	if raw[0] == '[' {
		if err := strict(raw, &specs); err != nil {
			return err
		}
	} else {
		specs = make([]spec, 1)
		if err := strict(raw, &specs[0]); err != nil {
			return err
		}
	}
	for _, s := range specs {
		if uri && s.Starts != nil {
			return errors.New("starts_with is only valid for user_agent")
		}
		var parts []string
		for _, v := range s.Starts {
			if v == "" {
				return errors.New("empty prefix")
			}
			parts = append(parts, "^"+regexp.QuoteMeta(v))
		}
		for _, v := range s.Contains {
			if v == "" {
				return errors.New("empty marker")
			}
			parts = append(parts, regexp.QuoteMeta(v))
		}
		if s.Regex != "" {
			parts = append(parts, s.Regex)
		}
		if len(parts) == 0 {
			return errors.New("missing match expression")
		}
		pattern, err := regexp.Compile("(?i)" + strings.Join(parts, "|"))
		if err != nil {
			return err
		}
		if pattern.MatchString("") {
			return errors.New("pattern matches an empty string")
		}
		switch s.Level {
		case "":
			s.Level = Likely
		case Likely, Confirmed, Hint:
		default:
			return fmt.Errorf("invalid level %q", s.Level)
		}
		what := f.Name + "'s own User-Agent, which its code sends"
		plain := "it used the name that " + f.Name + "'s code sends"
		if s.Level == Confirmed {
			plain = "it named itself " + f.Name
		}
		if uri {
			what = "a marker that " + f.Name + "'s code puts in its requests"
			plain = "its requests carry a mark that " + f.Name + "'s code adds"
		}
		if s.What != "" {
			what = s.What
		}
		if s.Plain != "" {
			plain = s.Plain
		}
		f.Signs = append(f.Signs, &Sign{f.Name, s.Level, what, plain, uri, pattern, prefilter.New(pattern)})
	}
	return nil
}

func parse(data []byte) (Family, error) {
	var obj struct {
		Name      string          `json:"name"`
		Sources   []string        `json:"sources"`
		UserAgent json.RawMessage `json:"user_agent"`
		URL       json.RawMessage `json:"url"`
	}
	var f Family
	if err := strict(data, &obj); err != nil {
		return f, err
	}
	if obj.Name == "" || len(obj.Sources) == 0 {
		return f, errors.New("name and sources required")
	}
	for _, s := range obj.Sources {
		if strings.TrimSpace(s) == "" {
			return f, errors.New("empty source")
		}
	}
	f.Name, f.Sources = obj.Name, obj.Sources
	if err := f.add(obj.UserAgent, false); err != nil {
		return f, err
	}
	if err := f.add(obj.URL, true); err != nil {
		return f, err
	}
	if len(f.Signs) == 0 {
		return f, errors.New("missing user_agent or url")
	}
	return f, nil
}

func Load() (Catalog, error) { return load(embedded) }
func load(root fs.FS) (Catalog, error) {
	entries, err := fs.ReadDir(root, "catalog")
	if err != nil {
		return nil, err
	}
	var catalog Catalog
	names := map[string]bool{}
	for _, dir := range entries {
		if !dir.IsDir() || strings.HasPrefix(dir.Name(), ".") || strings.HasPrefix(dir.Name(), "_") {
			continue
		}
		path := "catalog/" + dir.Name() + "/evidence.json"
		data, err := fs.ReadFile(root, path)
		if err != nil {
			return nil, err
		}
		f, err := parse(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		name := strings.ToLower(f.Name)
		if names[name] {
			return nil, fmt.Errorf("%s: duplicate framework %s", path, name)
		}
		names[name] = true
		catalog = append(catalog, f)
	}
	if len(catalog) == 0 {
		return nil, errors.New("empty framework catalog")
	}
	return catalog, nil
}

// Match returns at most one marker per family for one field. The caller
// gives User-Agent precedence when both fields identify the same family.
func (c Catalog) Match(s string, uri bool) []*Sign {
	folded := prefilter.Fold(s)
	var matches []*Sign
	for _, family := range c {
		for _, sign := range family.Signs {
			if sign.URL == uri && sign.filter.Possible(folded) && sign.pattern.MatchString(s) {
				matches = append(matches, sign)
				break
			}
		}
	}
	return matches
}
