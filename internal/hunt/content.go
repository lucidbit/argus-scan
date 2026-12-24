package hunt

import (
	"crypto/sha256"
	"embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/lucidbit/argus-scan/internal/logs"
	"github.com/lucidbit/argus-scan/internal/safe"
)

const (
	MaxFiles    = 500
	maxFile     = 256 << 10
	maxTotal    = 16 << 20
	maxEnvelope = 24 << 20
)

//go:embed web/*.json
var web embed.FS

//go:embed starter.json
var Starter []byte

type File struct {
	Name string `json:"name"`
	Data []byte `json:"data"`
}

type RuleInfo struct {
	Metadata
	Fields   []string `json:"fields"`
	Examples int      `json:"examples_passed"`
	Digest   string   `json:"sha256"`
}
type Source struct {
	Ref       string     `json:"ref"`
	Trust     string     `json:"trust"`
	SHA256    string     `json:"sha256"`
	Namespace string     `json:"namespace"`
	Version   int        `json:"version,omitempty"`
	Signer    string     `json:"signer,omitempty"`
	Manifest  string     `json:"manifest_sha256,omitempty"`
	Rules     []RuleInfo `json:"rules"`
}

type Catalog struct {
	Profile        string
	Content        []Source
	Rules          []*Rule
	Inputs         []logs.Input
	bytes, encoded int
}

var filename = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_-]{0,85}[.]json$")
var device = regexp.MustCompile("(?i)^(con|prn|aux|nul|com[0-9]|lpt[0-9])[.]")

// Read a bounded, regular file once. Protect its actual identity during
// input expansion and report publication.
func ReadFile(name string, limit int) ([]byte, logs.Input, error) {
	var ref logs.Input
	info, err := os.Lstat(name)
	if err != nil {
		return nil, ref, err
	}
	if !info.Mode().IsRegular() || info.Size() > int64(limit) {
		return nil, ref, fmt.Errorf("%s must be a regular file up to %d bytes", safe.Text(name), limit)
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, ref, err
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil {
		return nil, ref, err
	}
	if !current.Mode().IsRegular() || !os.SameFile(info, current) {
		return nil, ref, errors.New("input file changed while opening it")
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, ref, err
	}
	if len(b) > limit || int64(len(b)) != info.Size() {
		return nil, ref, errors.New("oversized or changing input")
	}
	return b, logs.Input{Path: name, Info: info}, nil
}

func checkName(name string) error {
	if !filename.MatchString(name) || device.MatchString(name) {
		return fmt.Errorf("unexpected entry %q. Use flat rule files such as export-all.json", safe.Text(name))
	}
	return nil
}

func (c *Catalog) Local(path string, single bool) ([]File, error) {
	return c.readRules(path, single, Source{Ref: "local", Trust: "local_unsigned"})
}
func (c *Catalog) readRules(path string, single bool, src Source) ([]File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	// A trailing separator or "/." makes Lstat follow a directory link.
	// Also ensure that filepath.Join below will read from the same location.
	if clean := filepath.Clean(path); clean != path {
		entry, err := os.Lstat(clean)
		if err != nil || !os.SameFile(entry, info) {
			return nil, errors.New("use a direct rule path without links or ambiguous parent directories")
		}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("use a direct rule path without links")
	}
	dir := path
	var names []string
	if info.IsDir() {
		d, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer d.Close()
		current, err := d.Stat()
		if err != nil {
			return nil, err
		}
		if !os.SameFile(info, current) {
			return nil, errors.New("rule directory changed while opening it")
		}
		names, err = d.Readdirnames(MaxFiles + 1)
		if err != nil && err != io.EOF {
			return nil, err
		}
		slices.Sort(names)
	} else if single {
		dir = filepath.Dir(path)
		names = []string{filepath.Base(path)}
	} else {
		return nil, errors.New("--rules needs a directory of draft JSON files. Use --pack for signed content")
	}
	if len(names) == 0 || len(names) > MaxFiles {
		return nil, fmt.Errorf("expected 1 to %d rule files", MaxFiles)
	}
	left := maxTotal - c.bytes
	var files []File
	for _, name := range names {
		if err := checkName(name); err != nil {
			return nil, err
		}
		b, ref, err := ReadFile(filepath.Join(dir, name), min(maxFile, left))
		if err != nil {
			return nil, err
		}
		left -= len(b)
		c.Inputs = append(c.Inputs, ref)
		files = append(files, File{name, b})
	}
	src.SHA256 = inventory(files)
	return files, c.add(files, src)
}

// DraftName checks the rule ID before using it as a local filename.
func DraftName(id string) (string, error) {
	team, base, _ := strings.Cut(id, "/")
	if !idPattern.MatchString(id) || team == "argus" || team == "web" {
		return "", errors.New("use a lowercase ID such as team/export-all. The names argus and web are reserved")
	}
	name := base + ".json"
	if err := checkName(name); err != nil {
		return "", err
	}
	return name, nil
}

func ValidateDraft(data []byte) error {
	var c Catalog
	return c.add([]File{{"draft.json", data}}, Source{Ref: "local", Trust: "local_unsigned"})
}

func inventory(files []File) string {
	h := sha256.New()
	h.Write([]byte("argus.local/1\x00"))
	for _, f := range files {
		sum := sha256.Sum256(f.Data)
		fmt.Fprintf(h, "%s\x00%d\x00", f.Name, len(f.Data))
		h.Write(sum[:])
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func (c *Catalog) Embedded() error {
	names, err := web.ReadDir("web")
	if err != nil {
		return err
	}
	var files []File
	for _, name := range names {
		data, err := web.ReadFile("web/" + name.Name())
		if err != nil {
			return err
		}
		files = append(files, File{name.Name(), data})
	}
	return c.add(files, Source{Ref: "web", Namespace: "web", Version: webRelease, Trust: "embedded", SHA256: inventory(files)})
}

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

// Only commit the new catalog after checking every rule and its examples.
func (c *Catalog) add(files []File, src Source) error {
	if len(files) == 0 || len(files)+len(c.Rules) > MaxFiles {
		return fmt.Errorf("expected 1 to %d total rules", MaxFiles)
	}
	for _, other := range c.Content {
		if other.Ref == src.Ref || (other.Namespace != "web" && src.Namespace != "web") {
			return errors.New("select at most one web pack and one team source")
		}
	}
	rules := slices.Clone(c.Rules)
	total := c.bytes
	seen := map[string]bool{}
	for _, r := range rules {
		seen[r.ID] = true
	}
	for i, f := range files {
		if err := checkName(f.Name); err != nil {
			return err
		}
		name := strings.ToLower(f.Name)
		if seen[name] || i > 0 && f.Name <= files[i-1].Name {
			return errors.New("duplicate or unordered content file")
		}
		seen[name] = true
		total += len(f.Data)
		if len(f.Data) > maxFile || total > maxTotal {
			return errors.New("rule files exceed the 256 KiB per file or 16 MiB total limit")
		}
		r := &Rule{Content: src.Ref, Digest: digest(f.Data)}
		if err := strict(f.Data, &r.Spec); err != nil {
			return draftError(f.Name, f.Data, err)
		}
		if err := r.check(); err != nil {
			return draftError(f.Name, f.Data, err)
		}
		ns, _, _ := strings.Cut(r.ID, "/")
		if ns == "argus" || ns == "web" && src.Trust == "local_unsigned" {
			return fmt.Errorf("%s: reserved namespace %q", f.Name, ns)
		}
		if src.Namespace == "" {
			src.Namespace = ns
		}
		if src.Namespace != ns {
			return fmt.Errorf("%s: expected namespace %s", f.Name, src.Namespace)
		}
		if seen[r.ID] {
			return fmt.Errorf("duplicate rule %s", r.ID)
		}
		seen[r.ID] = true
		rules = append(rules, r)
		src.Rules = append(src.Rules, RuleInfo{r.Metadata, r.Fields(), len(r.Examples), r.Digest})
	}
	slices.SortFunc(rules, func(a, b *Rule) int { return strings.Compare(a.ID, b.ID) })
	c.Rules, c.bytes = rules, total
	c.Content = append(c.Content, src)
	return nil
}
