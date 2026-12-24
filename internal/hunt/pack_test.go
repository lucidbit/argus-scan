package hunt

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func makeKey(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	pub, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(t.TempDir(), "team")
	if err := Publish(name+".key", KeyText("argus-private-v1", sk.Seed())); err != nil {
		t.Fatal(err)
	}
	if err := Publish(name+".pub", KeyText("argus-public-v1", pub)); err != nil {
		t.Fatal(err)
	}
	return name, sk
}

func TestPackIntegrity(t *testing.T) {
	prefix, sk := makeKey(t)
	other, _ := makeKey(t)
	d := t.TempDir()
	expires := time.Now().UTC().Add(time.Hour)
	b, err := Sign("../../docs/design/rule-packs/example/rules", "acme", 5, prefix+".key", &expires)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(d, "team.arguspack")
	verify := func(b []byte, team, pin, floor string) error {
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		var pins, minimum []string
		if pin != "" {
			pins = []string{"acme=" + pin}
		}
		if floor != "" {
			minimum = []string{"acme=" + floor}
		}
		trust, err := NewTrust([]string{"acme=" + team + ".pub"}, pins, minimum...)
		if err != nil {
			return err
		}
		var c Catalog
		if err := c.Pack(path, trust); err != nil {
			return err
		}
		return trust.CheckUsed(&c)
	}
	if err := verify(b, prefix, digest(b), "5"); err != nil {
		t.Fatal(err)
	}
	if err := verify(b, other, "", ""); err == nil {
		t.Fatal("wrong key")
	}
	if err := verify(b, prefix, digest([]byte("other")), ""); err == nil {
		t.Fatal("wrong pin")
	}
	if err := verify(b, prefix, "", "6"); err == nil {
		t.Fatal("replay below minimum")
	}
	if err := verify(append(b, '{'), prefix, "", ""); err == nil {
		t.Fatal("trailing content")
	}
	if err := verify(append([]byte(`{"signature":"",`), b[1:]...), prefix, "", ""); err == nil {
		t.Fatal("duplicate signature")
	}
	for name, change := range map[string]func(*envelope){
		"signature": func(e *envelope) { e.Signature[5] ^= 1 },
		"manifest":  func(e *envelope) { e.Manifest = append(e.Manifest, ' ') },
		"changed":   func(e *envelope) { e.Files[0].Data[20] ^= 1 },
		"added":     func(e *envelope) { e.Files = append(e.Files, e.Files[1]) },
		"removed":   func(e *envelope) { e.Files = e.Files[1:] },
		"reordered": func(e *envelope) { e.Files[0], e.Files[1] = e.Files[1], e.Files[0] },
	} {
		var e envelope
		if err := json.Unmarshal(b, &e); err != nil {
			t.Fatal(err)
		}
		change(&e)
		data, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		if err := verify(data, prefix, "", ""); err == nil {
			t.Error("accepted", name)
		}
	}
	for name, change := range map[string]func(*manifest){
		"expiry":             func(m *manifest) { then := time.Now().UTC().Add(-time.Hour); m.Expires = &then },
		"future":             func(m *manifest) { m.Created = time.Now().Add(time.Hour) },
		"namespace":          func(m *manifest) { m.Namespace = "web" },
		"unknown capability": func(m *manifest) { m.Requires = "argus.rule/20" },
		"zero release":       func(m *manifest) { m.Version = 0 },
		"wrong fingerprint":  func(m *manifest) { m.Fingerprint = strings.Repeat("a", 64) },
	} {
		var e envelope
		var m manifest
		if json.Unmarshal(b, &e) != nil || json.Unmarshal(e.Manifest, &m) != nil {
			t.Fatal("decode")
		}
		change(&m)
		e.Manifest, _ = json.Marshal(m)
		e.Signature = ed25519.Sign(sk, append([]byte(purpose), e.Manifest...))
		data, _ := json.Marshal(e)
		if err := verify(data, prefix, "", ""); err == nil {
			t.Error("accepted signed", name)
		}
	}
	if err := verify(b, prefix, digest(b), "4"); err != nil {
		t.Fatal("explicit rollback", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(prefix+".key", 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := Sign("../../docs/design/rule-packs/example/rules", "acme", 1, prefix+".key", nil); err == nil {
			t.Error("insecure private key accepted")
		}
	}
}

func TestWebPublisher(t *testing.T) {
	name, sk := makeKey(t)
	old := WebPublisher
	defer func() { WebPublisher = old }()
	if _, err := NewTrust([]string{"web=" + name + ".pub"}, nil); err == nil {
		t.Error("team key overrides publisher")
	}
	WebPublisher = base64.StdEncoding.EncodeToString(sk.Public().(ed25519.PublicKey))
	b, err := Sign("web", "web", 2, name+".key", nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "web.arguspack")
	if err := Publish(path, b); err != nil {
		t.Fatal(err)
	}
	if err := Publish(path, b); err == nil {
		t.Fatal("overwrote pack")
	}
	trust, _ := NewTrust(nil, nil)
	var c Catalog
	if err := c.Pack(path, trust); err != nil {
		t.Fatal(err)
	}
	if err := c.Embedded(); err == nil {
		t.Fatal("two web packs")
	}
	WebPublisher = ""
	if err := new(Catalog).Pack(path, trust); err == nil {
		t.Fatal("no publisher")
	}
}

func TestRuleDirectoryLink(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "drafts")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "example.json"), Starter, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skip(err)
	}
	for _, suffix := range []string{"", string(filepath.Separator), string(filepath.Separator) + "."} {
		if _, err := new(Catalog).Local(dir+suffix, false); err != nil {
			t.Fatal(err)
		}
		if _, err := new(Catalog).Local(link+suffix, false); err == nil {
			t.Errorf("accepted linked directory ending with %q", suffix)
		}
	}
}

func TestContentBounds(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "entry.json")
	if err := os.WriteFile(p, make([]byte, maxFile+1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := new(Catalog).Local(d, false); err == nil {
		t.Fatal("oversized input")
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", p); err == nil {
		if _, err := new(Catalog).Local(d, false); err == nil {
			t.Fatal("symlink")
		}
	}
	for _, name := range []string{"../x.json", "con.json", "x/y.json", "X.JSON", ".hidden.json", "foo.txt"} {
		if err := checkName(name); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
	if err := new(Catalog).add([]File{{"a.json", Starter}, {"b.json", Starter}}, Source{Ref: "local"}); err == nil {
		t.Fatal("duplicate ID")
	}
	if err := new(Catalog).add(make([]File, 501), Source{}); err == nil {
		t.Fatal("too many rules")
	}
}
