package frameworks

import (
	"encoding/json"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

func TestEmbeddedCatalog(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	disk, err := load(os.DirFS("."))
	if err != nil {
		t.Fatal(err)
	}
	if len(c) < 27 || len(disk) != len(c) {
		t.Fatalf("families on disk %d, embedded %d", len(disk), len(c))
	}
	files, err := fs.Glob(embedded, "catalog/*/evidence.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range files {
		data, err := embedded.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(data, &obj); err != nil {
			t.Fatal(err)
		}
		var name string
		if err := json.Unmarshal(obj["name"], &name); err != nil {
			t.Fatal(err)
		}
		t.Run(name, func(t *testing.T) {
			for _, field := range []string{"user_agent", "url"} {
				v := obj[field]
				if len(v) == 0 {
					continue
				}
				if v[0] != '[' {
					v = append(append([]byte{'['}, v...), ']')
				}
				var specs []spec
				if err := json.Unmarshal(v, &specs); err != nil {
					t.Fatal(err)
				}
				for _, s := range specs {
					level := s.Level
					if level == "" {
						level = Likely
					}
					check := func(input string) {
						for _, sign := range c.Match(input, field == "url") {
							if sign.Name == name && sign.Level == level {
								return
							}
						}
						t.Errorf("no %s sign for %s %q", level, field, input)
					}
					for _, term := range s.Starts {
						check(term + "1.0")
					}
					for _, term := range s.Contains {
						check("client " + term)
					}
				}
			}
		})
	}
}

func TestKnownSigns(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ value, name, level string }{
		{"ARTEX-Assessment/1.0 (engagement=EXAMPLE-1)", "ARTEX", Confirmed},
		{"norma/0.4", "ARTEX", Likely}, {"Mozilla/5.0 (spa-api-recon spider)", "ARTEX", Likely},
		{"artex-enrich/2.1", "ARTEX", Likely}, {"scopeweaver-enrich/1.0", "ARTEX", Likely},
		{"antifox/1.0", "ARTEX", Likely}, {"antifox-enrich/1.0", "ARTEX", Likely},
		{"artex-check/2.0", "ARTEX", Hint}, {"Artex-Sync/1.0", "ARTEX", Hint},
		{"RAPTOR Security Scanner (Authorized Testing)", "RAPTOR", Likely},
		{"/x/blitzstrike-ssrf-canary", "Blitz Strike", Likely}, {"/x?q=%3Cpctsttag%3E", "PentestCode", Likely},
		{"/files/report-xalgorix-nonexistent-m3k9x2", "Xalgorix", Likely},
	} {
		got := c.Match(tc.value, strings.HasPrefix(tc.value, "/"))
		if len(got) != 1 || got[0].Name != tc.name || got[0].Level != tc.level {
			t.Errorf("wrong match for %s: %v", tc.value, got)
		}
	}
	for _, input := range []string{"Martex/1.0", "cartexplorer/2", "curl/7.88.1", "antifoxtrot/2", "Mozilla/5.0 (Windows NT 10.0) artexpo", "Go-http-client/1.1", "/uploads/artex-test.php", "/?u=http://abc.oast.fun/", "/?q=xssTest123", "/api/nx-0123456789abcdef"} {
		if got := c.Match(input, strings.HasPrefix(input, "/")); len(got) > 0 {
			t.Errorf("unexpected %s for %s", got[0].Name, input)
		}
	}
}

// Appended client metadata must neither change a recognized product nor
// become part of the retained marker, even when it contains another label.
func FuzzARTEXEvidence(f *testing.F) {
	c, err := Load()
	if err != nil {
		f.Fatal(err)
	}
	for _, suffix := range []string{"", "(engagement=example)", "\r\n", "(spa-api-recon)", "é\u202e", "\xff"} {
		f.Add(suffix)
	}
	f.Fuzz(func(t *testing.T, suffix string) {
		for _, tc := range []struct {
			label    string
			strength int
		}{
			{"ARTEX-Assessment/1.0", ExplicitLabel},
			{"norma/0.4", SharedClient},
			{"(spa-api-recon spider)", RelatedTool},
		} {
			header := tc.label + " " + suffix
			m := ARTEXUserAgent(header, c.Match(header, false))
			if m == nil || m.Token != tc.label || m.Strength != tc.strength {
				t.Fatalf("metadata changed evidence for %q", tc.label)
			}
		}
	})
}

func TestCustomFamily(t *testing.T) {
	const source = `{"name":"Example","sources":["owner/repo @1234"],`
	const signs = `"user_agent":[{"starts_with":["Example/"],"level":"confirmed","what":"label"},{"level":"hint","contains":["example"]}],"url":{"regex":"ex[0-9a-f]{8}"}}`
	f, err := parse([]byte(source + signs))
	if err != nil {
		t.Fatal(err)
	}
	c := Catalog{f}
	agent, url := c.Match("example/2.0", false), c.Match("/x?id=ex0a1b2c3d", true)
	if len(agent) != 1 || agent[0].What != "label" || agent[0].Level != Confirmed || len(url) != 1 || url[0].Level != Likely {
		t.Fatal("wrong precedence")
	}
	for _, data := range []string{
		"{not json", source + `"user_agent":{"start":["x"]}}`,
		source + `"url":{"regex":"["}}`, source + `"url":{"starts_with":["a"]}}`, source + `"url":{"regex":".*"}}`,
		source + `"user_agent":{"regex":"test","level":"certain"}}`, source + `"user_agent":{"what":"no match"}}`,
		`{"name":"Example","sources":[]}`, source + signs + " {}",
	} {
		path := "catalog/example/evidence.json"
		_, err := load(fstest.MapFS{path: &fstest.MapFile{Data: []byte(data)}})
		if err == nil || !strings.Contains(err.Error(), path) {
			t.Errorf("%s returned %v", data, err)
		}
	}
}

func TestCatalogPrefilterMatchesRawRegexes(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	input, err := os.ReadFile("../../tests/fixtures/access.log")
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(strings.TrimSpace(string(input)), "\n") {
		for _, uri := range []bool{false, true} {
			var want []*Sign
			for _, family := range c {
				for _, sign := range family.Signs {
					if sign.URL == uri && sign.pattern.MatchString(line) {
						want = append(want, sign)
						break
					}
				}
			}
			if !slices.Equal(c.Match(line, uri), want) {
				t.Fatalf("different markers at line %d", i+1)
			}
		}
	}
}
