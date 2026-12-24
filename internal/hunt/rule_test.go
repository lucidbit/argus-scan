package hunt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lucidbit/argus-scan/internal/logs"
)

func TestSets(t *testing.T) {
	var c Catalog
	if err := c.Embedded(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Local("../../docs/design/rule-packs/example/rules", false); err != nil {
		t.Fatal(err)
	}
	if len(c.Rules) != 5 {
		t.Fatal(len(c.Rules))
	}
	for _, r := range c.Rules {
		for i, ex := range r.Examples {
			got, steps, err := r.Explain(i + 1)
			if err != nil || got != ex.Expect || len(steps) == 0 {
				t.Fatal(r.ID, i, got, err)
			}
		}
	}
}

func TestQueryCases(t *testing.T) {
	var c Catalog
	if err := c.add([]File{{"a.json", Starter}}, Source{Ref: "local", Trust: "local_unsigned"}); err != nil {
		t.Fatal(err)
	}
	for query, want := range map[string]verdict{
		"all=1": match, "all=%31": match, "all=%2531": miss, "all=0&%61ll=1": unknown,
		"x=1%26all%3D1": miss, "all=1x": miss, "all=1&bad=%2": unknown, "all": unknown,
		"all=1+": miss, "all=1&all=1": unknown, "": miss,
	} {
		v := newView(&logs.Request{Method: "GET", Host: "reports.example.test", Path: "/internal/export", Query: query})
		if got := c.Rules[0].root.eval(&v, nil).value; got != want {
			t.Errorf("%s = %s", query, got)
		}
	}
}

func FuzzDraft(f *testing.F) {
	f.Add(Starter)
	f.Add([]byte(`{"schema":"argus.rule/1","when":{"method":"GET"}}`))
	f.Add([]byte(`{"id":"test/a","id":"test/b"}`))
	f.Add([]byte(`{"examples":[{"request":{"unknown_field":""}}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxFile {
			t.Skip()
		}
		var c Catalog
		if err := c.add([]File{{"draft.json", data}}, Source{Ref: "local", Trust: "local_unsigned"}); err != nil {
			if len(c.Rules) != 0 || len(c.Content) != 0 {
				t.Fatal("invalid draft committed")
			}
			return
		}
		r := c.Rules[0]
		for i, x := range r.Examples {
			if got, _, err := r.Explain(i + 1); err != nil || got != x.Expect {
				t.Fatal("example and explanation disagree", i+1, got, err)
			}
		}
	})
}

func TestInvalidDraft(t *testing.T) {
	for _, s := range []string{
		strings.Replace(string(Starter), "\"id\":", "\"id\":\"acme/a\",\"id\":", 1),
		strings.Replace(string(Starter), "\"id\":", "\"ID\":", 1),
		strings.Replace(string(Starter), "\"match\"", "\"miss\"", 1),
		strings.Replace(string(Starter), "acme/export-all", "argus/a", 1),
		strings.Replace(string(Starter), "\"parameter\"", "\"parameter2\"", 1),
		string(Starter) + "{}",
	} {
		var c Catalog
		if err := c.add([]File{{"a.json", []byte(s)}}, Source{Ref: "local", Trust: "local_unsigned"}); err == nil {
			t.Error("invalid draft accepted")
		}
	}
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, ".draft.json"), Starter, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := new(Catalog).Local(d, false); err == nil {
		t.Fatal("hidden file")
	}
}
