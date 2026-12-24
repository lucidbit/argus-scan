package hunt

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/lucidbit/argus-scan/internal/logs"
)

// WebPublisher is the base64 public key pinned by the distributor at build
// time. A development build accepts the embedded web catalog only.
var WebPublisher string

const (
	webRelease = 1
	purpose    = "argus.pack/1\x00"
	capability = "argus.rule/1"
)

type entry struct {
	Name   string `json:"name"`
	Length int    `json:"length"`
	SHA256 string `json:"sha256"`
}

type manifest struct {
	Schema      string     `json:"schema"`
	Requires    string     `json:"requires"`
	Namespace   string     `json:"namespace"`
	Version     int        `json:"version"`
	Fingerprint string     `json:"signer"`
	Created     time.Time  `json:"created"`
	Expires     *time.Time `json:"expires,omitempty"`
	Files       []entry    `json:"files"`
}

type envelope struct {
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature"`
	Files     []File `json:"files"`
}

func fileEntry(f File) entry { return entry{f.Name, len(f.Data), digest(f.Data)} }

func KeyText(prefix string, b []byte) []byte {
	return []byte(prefix + " " + base64.StdEncoding.EncodeToString(b) + "\n")
}

func key(path, prefix string, n int) ([]byte, logs.Input, error) {
	b, ref, err := ReadFile(path, 4096)
	if err != nil {
		return nil, ref, err
	}
	if prefix == "argus-private-v1" && runtime.GOOS != "windows" && ref.Info.Mode().Perm()&0077 != 0 {
		return nil, ref, errors.New("restrict the private key to its owner (chmod 600)")
	}
	kind, s, _ := strings.Cut(strings.TrimSpace(string(b)), " ")
	value, err := base64.StdEncoding.Strict().DecodeString(s)
	if kind != prefix || err != nil || len(value) != n {
		return nil, ref, fmt.Errorf("expected an %s key", prefix)
	}
	return value, ref, nil
}

func Sign(dir, namespace string, release int, secret string, expires *time.Time) ([]byte, error) {
	seed, _, err := key(secret, "argus-private-v1", ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	sk := ed25519.NewKeyFromSeed(seed)
	src := Source{Ref: "local", Trust: "local_unsigned"}
	if namespace == "web" {
		if WebPublisher != base64.StdEncoding.EncodeToString(sk.Public().(ed25519.PublicKey)) {
			return nil, errors.New("only the pinned web publisher can sign this namespace")
		}
		src = Source{Ref: "web", Trust: "publisher", Namespace: "web"}
	}
	var c Catalog
	files, err := c.readRules(dir, false, src)
	if err != nil {
		return nil, err
	}
	if release <= 0 || namespace != c.Content[0].Namespace {
		return nil, errors.New("specify a positive version and the draft namespace")
	}
	m := manifest{Schema: "argus.pack/1", Requires: capability, Namespace: namespace, Version: release, Fingerprint: digest(sk.Public().(ed25519.PublicKey)), Created: time.Now().UTC(), Expires: expires}
	if expires != nil && !expires.After(m.Created) {
		return nil, errors.New("expiry must be in the future")
	}
	for _, f := range files {
		m.Files = append(m.Files, fileEntry(f))
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	out, err := json.Marshal(envelope{Manifest: b, Signature: ed25519.Sign(sk, append([]byte(purpose), b...)), Files: files})
	if err != nil || len(out) > maxEnvelope {
		return nil, errors.New("pack exceeds envelope limit")
	}
	return out, nil
}

type Trust struct {
	keys    map[string]ed25519.PublicKey
	pins    map[string]string
	minimum map[string]int
	inputs  []logs.Input
}

// A key file can authorize its assigned team only. In particular a team
// cannot replace the embedded profile by selecting a reserved namespace.
func NewTrust(bindings, pins []string, floors ...string) (*Trust, error) {
	t := &Trust{keys: map[string]ed25519.PublicKey{}, pins: map[string]string{}}
	t.minimum = map[string]int{}
	for _, pair := range floors {
		ns, s, ok := strings.Cut(pair, "=")
		n, err := strconv.Atoi(s)
		if !ok || !idPattern.MatchString(ns+"/a") || err != nil || n < 1 || t.minimum[ns] != 0 {
			return nil, errors.New("--min-version expects a unique namespace=NUMBER")
		}
		t.minimum[ns] = n
	}
	for _, b := range bindings {
		ns, path, ok := strings.Cut(b, "=")
		if !ok || !idPattern.MatchString(ns+"/a") || ns == "argus" || ns == "web" || t.keys[ns] != nil {
			return nil, errors.New("--trust expects a unique team=FILE.pub")
		}
		k, ref, err := key(path, "argus-public-v1", ed25519.PublicKeySize)
		if err != nil {
			return nil, err
		}
		t.keys[ns] = k
		t.inputs = append(t.inputs, ref)
	}
	for _, s := range pins {
		ns, x, ok := strings.Cut(s, "=")
		b, err := hex.DecodeString(x)
		if !ok || !idPattern.MatchString(ns+"/a") || err != nil || len(b) != 32 || t.pins[ns] != "" {
			return nil, errors.New("--pin expects a unique namespace=SHA256")
		}
		t.pins[ns] = strings.ToLower(x)
	}
	return t, nil
}

func (t *Trust) CheckUsed(sets ...*Catalog) error {
	used := map[string]bool{}
	for _, c := range sets {
		for _, s := range c.Content {
			if s.Trust == "verified" {
				used[s.Namespace] = true
			}
		}
	}
	for ns := range t.keys {
		if !used[ns] {
			return fmt.Errorf("unused trust key for %s", ns)
		}
	}
	for ns := range t.minimum {
		if !used[ns] {
			return fmt.Errorf("unused minimum version for %s", ns)
		}
	}
	for ns := range t.pins {
		if !used[ns] {
			return fmt.Errorf("unused pin for %s", ns)
		}
	}
	return nil
}

func (c *Catalog) Pack(path string, t *Trust) error {
	data, ref, err := ReadFile(path, maxEnvelope-c.encoded)
	if err != nil {
		return err
	}
	c.Inputs = append(c.Inputs, ref)
	c.Inputs = append(c.Inputs, t.inputs...)
	c.encoded += len(data)
	var env envelope
	if err = strict(data, &env); err != nil {
		return fmt.Errorf("invalid pack: %w", err)
	}
	if len(env.Manifest) > 1<<20 || len(env.Files) > MaxFiles || len(env.Signature) != ed25519.SignatureSize {
		return errors.New("invalid pack inventory or signature")
	}
	var m manifest
	if err := strict(env.Manifest, &m); err != nil {
		return fmt.Errorf("invalid manifest: %w", err)
	}
	if !idPattern.MatchString(m.Namespace+"/a") || m.Namespace == "argus" {
		return errors.New("invalid publisher namespace")
	}
	pub := t.keys[m.Namespace]
	if m.Namespace == "web" {
		pub, err = base64.StdEncoding.Strict().DecodeString(WebPublisher)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return errors.New("no web publisher pinned in this build. Use the embedded hunt profile")
		}
	} else if pub == nil {
		return fmt.Errorf("unverified pack %s v%d, claimed fingerprint %.64q. Verify independently and supply --trust %s=FILE.pub", m.Namespace, m.Version, m.Fingerprint, m.Namespace)
	}
	if !ed25519.Verify(pub, append([]byte(purpose), env.Manifest...), env.Signature) || digest(pub) != m.Fingerprint {
		return errors.New("pack signature or publisher key does not match")
	}
	sum := digest(data)
	if pin := t.pins[m.Namespace]; pin != "" && pin != sum {
		return errors.New("pack does not match the pinned SHA-256")
	}
	if m.Version < 1 || m.Schema != "argus.pack/1" || m.Requires != capability || m.Created.IsZero() {
		return errors.New("unsupported pack format, release or rule engine")
	}
	floor := t.minimum[m.Namespace]
	if m.Namespace == "web" {
		floor = max(floor, webRelease)
	}
	if m.Version < floor {
		return fmt.Errorf("release %d below the required minimum of %d", m.Version, floor)
	}
	if m.Created.After(time.Now().Add(5 * time.Minute)) {
		return errors.New("pack creation date is in the future. Check the clock")
	}
	if m.Expires != nil && (!time.Now().Before(*m.Expires) || !m.Expires.After(m.Created)) {
		return errors.New("pack has expired")
	}
	if len(m.Files) != len(env.Files) {
		return errors.New("pack inventory count changed")
	}
	for i, file := range env.Files {
		if m.Files[i] != fileEntry(file) {
			return fmt.Errorf("pack inventory mismatch at file %d", i+1)
		}
	}
	return c.add(env.Files, Source{Ref: m.Namespace, Namespace: m.Namespace, Trust: "verified", SHA256: sum, Signer: m.Fingerprint, Version: m.Version, Manifest: digest(env.Manifest)})
}

// Publish creates a new file only. Linking a completed private sibling
// prevents a concurrent writer from replacing the user's original.
func Publish(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".argus-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Link(f.Name(), path)
}
