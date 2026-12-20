package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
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

// listedDigests reads a digest file the way sha256sum -c does.
func listedDigests(t *testing.T, path string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := readSums(b)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range entries {
		out[e.name] = e.digest
	}
	return out
}

// Every file a report writes has its digest recorded: in SHA256SUMS and the
// JSON provenance for a directory, and beside a single file.
func TestOutputDigests(t *testing.T) {
	dir := t.TempDir()
	bundle := filepath.Join(dir, "review")
	code, _, diag := invoke(demoLog, "-", "-o", bundle, "--timeline")
	if code != 2 {
		t.Fatal(code, diag)
	}
	// The terminal names one digest, of SHA256SUMS, to note for the whole
	// directory.
	if all, _ := fileDigest(t, filepath.Join(bundle, "SHA256SUMS")); !strings.Contains(diag, "SHA256SUMS, which lists every file: "+all+"\n") {
		t.Errorf("directory digest missing: %q", diag)
	}
	sums := listedDigests(t, filepath.Join(bundle, "SHA256SUMS"))
	files := []string{"report.html", "findings.csv", "evidence.csv", "endpoints.csv", "lookups.csv", "timeline.csv", "report.json"}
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
		if s := listedDigests(t, path+".sha256"); s[name] != digest || !strings.Contains(diag, "(SHA-256 "+digest+")") {
			t.Errorf("%s: sidecar %v, stderr %q", name, s, diag)
		}
	}
	// Aggregate reports stay free of digests, and one that replaces a full
	// report removes the digest that no longer describes it.
	shared := filepath.Join(dir, "review.json")
	invoke(demoLog, "-", "--share", "-o", shared)
	if _, err := os.Stat(shared + ".sha256"); !os.IsNotExist(err) {
		t.Error("shared report has a digest file")
	}
	invoke(demoLog, "-", "--share", "-o", filepath.Join(dir, "shared"))
	if _, err := os.Stat(filepath.Join(dir, "shared", "SHA256SUMS")); !os.IsNotExist(err) {
		t.Error("shared directory has SHA256SUMS")
	}
}

// The digest file is checked with the report, before the scan.
func TestDigestFileDestination(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "access.log")
	if err := os.WriteFile(log, []byte(demoLog), 0o600); err != nil {
		t.Fatal(err)
	}
	// The digest file of the requested report would replace a log.
	if err := os.Link(log, filepath.Join(dir, "review.json.sha256")); err != nil {
		t.Skip(err)
	}
	code, _, diag := invoke("", log, "-o", filepath.Join(dir, "review.json"))
	if code != 1 || !strings.Contains(diag, "one of the logs") {
		t.Errorf("%d %q", code, diag)
	}
	if _, err := os.Stat(filepath.Join(dir, "review.json")); !os.IsNotExist(err) {
		t.Error("report written before the digest file was checked")
	}
	if b, _ := os.ReadFile(log); string(b) != demoLog {
		t.Error("log replaced")
	}
}

// Names holding a backslash or line break use the escaped sha256sum form.
func TestDigestNameEscaping(t *testing.T) {
	var b strings.Builder
	digest := strings.Repeat("ab", 32)
	names := []string{"plain.json", `a\b.json`, "two\nlines.json", "carriage\r.json"}
	for _, name := range names {
		if err := sums(report.Output{Name: name, SHA256: digest})(&b); err != nil {
			t.Fatal(err)
		}
	}
	want := digest + "  plain.json\n\\" + digest + `  a\\b.json` + "\n\\" + digest + `  two\nlines.json` + "\n\\" + digest + `  carriage\r.json` + "\n"
	if b.String() != want {
		t.Errorf("got %q", b.String())
	}
	list := b.String()
	if filepath.Separator == '\\' {
		// A backslash separates folders on Windows, so a listed name
		// holding one could reach outside the report.
		if _, err := readSums([]byte(list)); err == nil {
			t.Error("accepted a name holding a folder separator")
		}
		first, rest, _ := strings.Cut(list, "\n")
		_, rest, _ = strings.Cut(rest, "\n")
		list, names = first+"\n"+rest, slices.Delete(names, 1, 2)
	}
	entries, err := readSums([]byte(list))
	if err != nil || len(entries) != len(names) {
		t.Fatal(entries, err)
	}
	for i, e := range entries {
		if e.name != names[i] || e.digest != digest {
			t.Errorf("entry %d: %+v", i, e)
		}
	}
	for _, bad := range []string{"", "x  report.json", digest + " report.json", digest + "  ../outside", digest + "  /etc/passwd", digest + "  sub/report.json", digest + "  .."} {
		if _, err := readSums([]byte(bad + "\n")); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	// Binary mode and Windows line endings, as other tools write them.
	if e, err := readSums([]byte(strings.ToUpper(digest) + " *report.json\r\n")); err != nil || e[0].name != "report.json" || e[0].digest != digest {
		t.Error(e, err)
	}
}

func TestVerify(t *testing.T) {
	dir := t.TempDir()
	review := filepath.Join(dir, "review")
	if code, _, diag := invoke(demoLog, "-", "-o", review); code != 2 {
		t.Fatal(code, diag)
	}
	all, _ := fileDigest(t, filepath.Join(review, "SHA256SUMS"))
	code, out, diag := invoke("", "verify", review)
	if code != 0 || strings.Count(out, ": OK\n") != 6 || !strings.Contains(out, "SHA256SUMS: "+all+"\n") || diag != "" {
		t.Fatalf("%d %q %q", code, out, diag)
	}
	// The list itself can be named, as with sha256sum -c.
	if code, out, _ := invoke("", "verify", filepath.Join(review, "SHA256SUMS")); code != 0 || strings.Count(out, ": OK\n") != 6 {
		t.Errorf("%d %q", code, out)
	}
	// A changed, a missing and an added file each fail verification.
	if err := os.WriteFile(filepath.Join(review, "findings.csv"), []byte("edited\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(review, "lookups.csv")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(review, "notes.txt"), []byte("added\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, diag = invoke("", "verify", review)
	for _, want := range []string{"findings.csv: CHANGED\n", "lookups.csv: MISSING\n", "notes.txt: NOT LISTED\n", "report.json: OK\n", "SHA256SUMS: " + all} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
	if code != 1 || !strings.Contains(diag, "verification failed for 3 files") {
		t.Errorf("%d %q", code, diag)
	}

	single := filepath.Join(dir, "review.json")
	invoke(demoLog, "-", "-o", single)
	digest, _ := fileDigest(t, single)
	for _, arg := range []string{single, single + ".sha256"} {
		if code, out, _ := invoke("", "verify", arg); code != 0 || out != "review.json: OK\nSHA-256 of "+single+": "+digest+"\n" {
			t.Errorf("%s: %d %q", arg, code, out)
		}
	}
	if err := os.WriteFile(single, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := invoke("", "verify", single); code != 1 || !strings.HasPrefix(out, "review.json: CHANGED\n") {
		t.Errorf("%d %q", code, out)
	}

	for _, args := range [][]string{{"verify"}, {"verify", "--details"}, {"verify", review, single}} {
		if code, _, diag := invoke("", args...); code != 1 || !strings.Contains(diag, "argus verify REPORT") {
			t.Errorf("%v: %d %q", args, code, diag)
		}
	}
	if code, _, diag := invoke("", "verify", filepath.Join(dir, "missing")); code != 1 || diag == "" {
		t.Errorf("%d %q", code, diag)
	}
	plain := filepath.Join(dir, "plain.txt")
	os.WriteFile(plain, []byte("x"), 0o600)
	if code, _, diag := invoke("", "verify", plain); code != 1 || !strings.Contains(diag, "plain.txt.sha256 not found") {
		t.Errorf("%d %q", code, diag)
	}
}

// Verification stops when interrupted.
func TestVerifyCanceled(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	os.WriteFile(path, []byte("{}"), 0o600)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fileSHA256(ctx, path); err == nil {
		t.Error("hashing ignored cancellation")
	}
}
