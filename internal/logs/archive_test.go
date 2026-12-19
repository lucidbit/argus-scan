package logs

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func logLines(prefix string, n int) []byte {
	var b bytes.Buffer
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "%s.%d - - [12/Nov/2026:09:%02d:%02d +0000] \"GET /z/%d HTTP/1.1\" 200 10 \"-\" \"curl/8\"\n", prefix, i%200+1, i/60%60, i%60, i)
	}
	return b.Bytes()
}

func gz(b []byte) []byte {
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	w.Write(b)
	w.Close()
	return out.Bytes()
}

type member struct {
	name string
	data []byte
}

func zipOf(t *testing.T, members ...member) []byte {
	t.Helper()
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for _, m := range members {
		if strings.HasSuffix(m.name, "/") {
			w.Create(m.name)
			continue
		}
		// Store members uncompressed, so a test can damage one exactly.
		f, err := w.CreateHeader(&zip.FileHeader{Name: m.name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		f.Write(m.data)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func read(t *testing.T, stdin io.Reader, paths ...string) (Stats, []Request) {
	t.Helper()
	files, err := Expand(paths)
	if err != nil {
		t.Fatal(err)
	}
	var got []Request
	stats, err := ReadSelected(context.Background(), files, stdin, nil, Selection{}, func(r Request) error {
		got = append(got, r)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return stats, got
}

func TestArchives(t *testing.T) {
	dir := t.TempDir()
	web1, web2, inner := logLines("192.0.2", 300), logLines("198.18.0", 200), logLines("203.0.113", 100)
	nested := zipOf(t, member{"deep/inner.log", inner}, member{"inner.log.xz", fixture(t, "sample-log.xz")})
	members := []member{
		{"web1/", nil}, {"web1/access.log", web1}, {"web2/access.log.gz", gz(web2)},
		{"nested.zip", nested}, {"edge.log.zst", fixture(t, "sample-log.zst")},
	}
	archive := zipOf(t, members...)
	path := filepath.Join(dir, "logs.zip")
	os.WriteFile(path, archive, 0o600)

	stats, got := read(t, nil, path)
	want := map[string]struct {
		requests, members int
		sha               string
	}{
		"logs.zip":                             {0, 4, digest(archive)},
		"logs.zip!/web1/access.log":            {300, 0, digest(web1)},
		"logs.zip!/web2/access.log.gz":         {200, 0, digest(gz(web2))},
		"logs.zip!/nested.zip":                 {0, 2, digest(nested)},
		"logs.zip!/nested.zip!/deep/inner.log": {100, 0, digest(inner)},
		"logs.zip!/nested.zip!/inner.log.xz":   {400, 0, digest(fixture(t, "sample-log.xz"))},
		"logs.zip!/edge.log.zst":               {400, 0, digest(fixture(t, "sample-log.zst"))},
	}
	if len(stats.Files) != len(want) || stats.Requests != 1400 || len(stats.Errors) != 0 {
		t.Fatalf("%d files, %d requests, errors %v", len(stats.Files), stats.Requests, stats.Errors)
	}
	for i, f := range stats.Files {
		rel := strings.TrimPrefix(f.Path, dir+"/")
		w, ok := want[rel]
		if !ok || f.Requests != w.requests || f.Members != w.members || f.SHA256 != w.sha {
			t.Errorf("file %d %s: %+v, want %+v", i+1, rel, f, w)
		}
	}
	// Records cite their member and its position in the file list.
	first := got[0]
	if first.File != "logs.zip!/web1/access.log" || first.FileNumber != 2 || first.Line != 1 {
		t.Errorf("first record %s #%d line %d", first.File, first.FileNumber, first.Line)
	}

	// A member can be named directly, and its line verified by digest.
	_, only := read(t, nil, path+"!/nested.zip!/inner.log.xz")
	if len(only) != 400 {
		t.Errorf("named member: %d requests", len(only))
	}
	line, err := VerifiedLine(context.Background(), Input{Path: path + "!/web2/access.log.gz"}, nil, digest(gz(web2)), 3)
	if err != nil || !strings.Contains(line, "/z/2 ") {
		t.Errorf("verified line: %q %v", line, err)
	}
	if _, err := VerifiedLine(context.Background(), Input{Path: path + "!/web2/missing.log"}, nil, digest(web2), 1); err == nil {
		t.Error("missing member verified")
	}
	sample, err := Inspect(context.Background(), Input{Path: path}, nil)
	if err != nil || sample.Formats["combined"] != 500 {
		t.Errorf("inspect: %+v %v", sample, err)
	}

	// The same archive from standard input, and compressed, is spooled.
	_, fromStdin := read(t, bytes.NewReader(archive), "-")
	compressed := filepath.Join(dir, "logs.zip.gz")
	os.WriteFile(compressed, gz(archive), 0o600)
	_, fromGzip := read(t, nil, compressed)
	if len(fromStdin) != 1400 || len(fromGzip) != 1400 {
		t.Errorf("stdin %d, gzip %d requests", len(fromStdin), len(fromGzip))
	}
	leftovers, _ := filepath.Glob(filepath.Join(os.TempDir(), "argus-archive-*"))
	if len(leftovers) != 0 {
		t.Errorf("spooled archives left behind: %v", leftovers)
	}
}

func TestArchiveLimitsAndDamage(t *testing.T) {
	dir := t.TempDir()
	// Archives nested deeper than the limit are reported, not read.
	deep := zipOf(t, member{"a.log", logLines("192.0.2", 5)})
	for i := 0; i < maxArchiveDepth; i++ {
		deep = zipOf(t, member{fmt.Sprintf("level%d.zip", i), deep})
	}
	path := filepath.Join(dir, "deep.zip")
	os.WriteFile(path, deep, 0o600)
	stats, got := read(t, nil, path)
	if len(got) != 0 || len(stats.Errors) != 1 {
		t.Errorf("deep: %d requests, errors %v", len(got), stats.Errors)
	}
	// A damaged member is reported. The others are read.
	good, bad := logLines("192.0.2", 50), logLines("198.18.0", 50)
	archive := zipOf(t, member{"good.log", good}, member{"bad.log", bad})
	i := bytes.Index(archive, []byte("198.18.0.7 "))
	if i < 0 {
		t.Fatal("member text not stored")
	}
	archive[i+3] ^= 1
	path = filepath.Join(dir, "damaged.zip")
	os.WriteFile(path, archive, 0o600)
	stats, got = read(t, nil, path)
	if stats.Files[1].Requests != 50 || stats.Errors[filepath.Join(dir, "damaged.zip")+"!/bad.log"] == "" {
		t.Errorf("damaged: %+v %v", stats.Files, stats.Errors)
	}
	// A spooled archive counts against the expansion budget.
	big := filepath.Join(dir, "big.zip.gz")
	os.WriteFile(big, gz(zipOf(t, member{"a.log", logLines("192.0.2", 1000)})), 0o600)
	remaining := int64(10_000)
	if _, err := openUnit(context.Background(), inputUnit(context.Background(), Input{Path: big}, nil), &remaining, io.Discard); err != errExpanded {
		t.Errorf("expansion: %v", err)
	}
}

// Archives made by the zip tool: deflated members in a tree, and an
// encrypted member, which is reported while the rest are read.
func TestZipTool(t *testing.T) {
	if _, err := exec.LookPath("zip"); err != nil {
		t.Skip("zip is not installed")
	}
	dir := t.TempDir()
	tree := filepath.Join(dir, "tree")
	os.MkdirAll(filepath.Join(tree, "var/log/nginx"), 0o700)
	os.WriteFile(filepath.Join(tree, "var/log/nginx/access.log"), logLines("192.0.2", 500), 0o600)
	os.WriteFile(filepath.Join(tree, "var/log/nginx/access.log.1.gz"), gz(logLines("198.18.0", 300)), 0o600)
	os.WriteFile(filepath.Join(tree, "secret.log"), logLines("203.0.113", 10), 0o600)
	run := func(args ...string) {
		cmd := exec.Command("zip", args...)
		cmd.Dir = tree
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("zip %v: %v %s", args, err, out)
		}
	}
	run("-q", "-r", "-9", "../logs.zip", "var")
	run("-q", "-P", "pw", "../logs.zip", "secret.log")
	stats, got := read(t, nil, filepath.Join(dir, "logs.zip"))
	if len(got) != 800 || len(stats.Errors) != 1 || stats.Errors[filepath.Join(dir, "logs.zip")+"!/secret.log"] == "" {
		t.Fatalf("%d requests, errors %v", len(got), stats.Errors)
	}
}

// Members compressed with zstd, xz or bzip2 inside the archive.
func TestZipMethods(t *testing.T) {
	plain := logLines("192.0.2", 400)
	expected := 400
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for _, m := range []struct {
		name   string
		method uint16
		data   []byte
	}{{"a.log", zipZstd, fixture(t, "sample-log.zst")}, {"b.log", zipXZ, fixture(t, "sample-log.xz")}} {
		// The fixtures hold the same 400 lines.
		text := decodeFixture(t, m.data)
		f, err := w.CreateRaw(&zip.FileHeader{Name: m.name, Method: m.method, CRC32: crc32.ChecksumIEEE(text),
			CompressedSize64: uint64(len(m.data)), UncompressedSize64: uint64(len(text))})
		if err != nil {
			t.Fatal(err)
		}
		f.Write(m.data)
		expected += 400
	}
	f, _ := w.CreateHeader(&zip.FileHeader{Name: "c.log", Method: zip.Deflate})
	f.Write(plain)
	w.Close()
	path := filepath.Join(t.TempDir(), "methods.zip")
	os.WriteFile(path, out.Bytes(), 0o600)
	stats, got := read(t, nil, path)
	if len(got) != expected || len(stats.Errors) != 0 {
		t.Fatalf("%d requests, errors %v", len(got), stats.Errors)
	}
	if _, err := exec.LookPath("7z"); err == nil {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "x.log"), plain, 0o600)
		cmd := exec.Command("7z", "a", "-tzip", "-mm=BZip2", "bz.zip", "x.log")
		cmd.Dir = dir
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("7z: %v %s", err, b)
		}
		if _, got := read(t, nil, filepath.Join(dir, "bz.zip")); len(got) != 400 {
			t.Errorf("bzip2 member: %d requests", len(got))
		}
		cmd = exec.Command("7z", "a", "-tzip", "-mm=Deflate64", "d64.zip", "x.log")
		cmd.Dir = dir
		cmd.Run()
		if stats, _ := read(t, nil, filepath.Join(dir, "d64.zip")); !strings.Contains(fmt.Sprint(stats.Errors), "unsupported compression method 9") {
			t.Errorf("Deflate64: %v", stats.Errors)
		}
	}
}

func decodeFixture(t *testing.T, data []byte) []byte {
	t.Helper()
	text, closer, err := decompress(bufio.NewReader(bytes.NewReader(data)))
	if err != nil {
		t.Fatal(err)
	}
	defer closer()
	b, err := io.ReadAll(text)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
