package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lucidbit/argus-scan/internal/report"
)

func fileDigest(t *testing.T, path string) (string, int64) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:]), int64(len(b))
}

// readSums parses the sha256sum format.
func readSums(t *testing.T, path string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		digest, name, ok := strings.Cut(line, "  ")
		if !ok || len(digest) != 64 {
			t.Fatalf("bad line %q", line)
		}
		out[name] = digest
	}
	return out
}

// Every file a report writes has its digest recorded: in SHA256SUMS and the
// JSON provenance for a directory, and beside a single file.
func TestOutputDigests(t *testing.T) {
	dir := t.TempDir()
	bundle := filepath.Join(dir, "review")
	code, _, diag := invoke(demoLog, "-", "-o", bundle)
	if code != 2 {
		t.Fatal(code, diag)
	}
	// The terminal names one digest, of SHA256SUMS, to note for the whole
	// directory.
	if all, _ := fileDigest(t, filepath.Join(bundle, "SHA256SUMS")); !strings.Contains(diag, "(SHA256SUMS SHA-256 "+all+")") {
		t.Errorf("directory digest missing: %q", diag)
	}
	sums := readSums(t, filepath.Join(bundle, "SHA256SUMS"))
	files := []string{"report.html", "findings.csv", "evidence.csv", "endpoints.csv", "lookups.csv", "report.json"}
	if len(sums) != len(files) {
		t.Fatalf("SHA256SUMS lists %v", sums)
	}
	for _, name := range files {
		if got, _ := fileDigest(t, filepath.Join(bundle, name)); sums[name] != got {
			t.Errorf("%s: listed %s, actual %s", name, sums[name], got)
		}
	}
	var doc struct {
		Provenance struct {
			Outputs []report.Output `json:"outputs"`
		} `json:"provenance"`
	}
	b, _ := os.ReadFile(filepath.Join(bundle, "report.json"))
	if err := json.Unmarshal(b, &doc); err != nil || len(doc.Provenance.Outputs) != len(files)-1 {
		t.Fatalf("provenance outputs %+v %v", doc.Provenance.Outputs, err)
	}
	for _, o := range doc.Provenance.Outputs {
		if digest, size := fileDigest(t, filepath.Join(bundle, o.Name)); o.SHA256 != digest || o.Bytes != size {
			t.Errorf("%s: provenance %s %d, actual %s %d", o.Name, o.SHA256, o.Bytes, digest, size)
		}
	}
	for _, name := range []string{"review.json", "review.jsonl", "review.txt", "events.jsonl"} {
		path := filepath.Join(dir, name)
		args := []string{"-", "-o", path}
		if name == "events.jsonl" {
			args = append(args, "--events")
		}
		_, _, diag := invoke(demoLog, args...)
		digest, _ := fileDigest(t, path)
		if s := readSums(t, path+".sha256"); s[name] != digest || !strings.Contains(diag, "SHA-256 "+digest) {
			t.Errorf("%s: sidecar %v, stderr %q", name, s, diag)
		}
	}
	// Aggregate reports stay free of digests.
	shared := filepath.Join(dir, "shared.json")
	invoke(demoLog, "-", "--share", "-o", shared)
	if _, err := os.Stat(shared + ".sha256"); !os.IsNotExist(err) {
		t.Error("shared report has a digest file")
	}
}
