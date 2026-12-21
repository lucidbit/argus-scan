package logs

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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
		rel := filepath.ToSlash(strings.TrimPrefix(f.Path, dir+string(filepath.Separator)))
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

type tarEntry struct {
	header tar.Header
	data   []byte
}

func tarOf(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var out bytes.Buffer
	w := tar.NewWriter(&out)
	for _, e := range entries {
		h := e.header
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(e.data))
		}
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		if err := w.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		w.Write(e.data)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// Evidence collectors on Unix hosts write tar archives, often compressed.
// Each regular member reads as its own file with its own digest.
func TestTarArchives(t *testing.T) {
	dir := t.TempDir()
	web1, web2 := logLines("192.0.2", 300), logLines("198.18.0", 200)
	long := "var/log/nginx/" + strings.Repeat("a", 120) + "/access.log"
	archive := tarOf(t,
		tarEntry{tar.Header{Name: "./var/log/nginx/", Typeflag: tar.TypeDir}, nil},
		tarEntry{tar.Header{Name: "./var/log/nginx/access.log"}, web1},
		tarEntry{tar.Header{Name: "var/log/nginx/current", Typeflag: tar.TypeSymlink, Linkname: "access.log"}, nil},
		tarEntry{tar.Header{Name: long, Format: tar.FormatPAX}, web2},
		tarEntry{tar.Header{Name: "var/log/nginx/access.log.2.gz"}, gz(web2)},
	)
	plain := filepath.Join(dir, "triage.tar")
	compressed := filepath.Join(dir, "triage.tar.gz")
	os.WriteFile(plain, archive, 0o600)
	os.WriteFile(compressed, gz(archive), 0o600)
	for _, path := range []string{plain, compressed} {
		stats, got := read(t, nil, path)
		base := filepath.Base(path)
		want := map[string]struct {
			requests, members int
			sha               string
		}{
			base:                                     {0, 3, digest(map[string][]byte{plain: archive, compressed: gz(archive)}[path])},
			base + "!/var/log/nginx/access.log":      {300, 0, digest(web1)},
			base + "!/" + long:                       {200, 0, digest(web2)},
			base + "!/var/log/nginx/access.log.2.gz": {200, 0, digest(gz(web2))},
		}
		if len(stats.Files) != len(want) || stats.Requests != 700 || len(stats.Errors) != 0 {
			t.Fatalf("%s: %d files, %d requests, errors %v", base, len(stats.Files), stats.Requests, stats.Errors)
		}
		for _, f := range stats.Files {
			rel := filepath.ToSlash(strings.TrimPrefix(f.Path, dir+string(filepath.Separator)))
			if w, ok := want[rel]; !ok || f.Requests != w.requests || f.Members != w.members || f.SHA256 != w.sha {
				t.Errorf("%s: %+v, want %+v", rel, f, w)
			}
		}
		if got[0].File != base+"!/var/log/nginx/access.log" || got[0].Line != 1 {
			t.Errorf("%s: first record %s line %d", base, got[0].File, got[0].Line)
		}
		line, err := VerifiedLine(context.Background(), Input{Path: path + "!/var/log/nginx/access.log"}, nil, digest(web1), 3)
		if err != nil || !strings.Contains(line, "/z/2 ") {
			t.Errorf("%s: verified line %q %v", base, line, err)
		}
	}
	// A tar inside a zip is spooled like a nested zip.
	outer := filepath.Join(dir, "outer.zip")
	os.WriteFile(outer, zipOf(t, member{"host1/triage.tar.gz", gz(archive)}), 0o600)
	if stats, _ := read(t, nil, outer); stats.Requests != 700 || len(stats.Errors) != 0 {
		t.Errorf("tar in zip: %d requests, %v", stats.Requests, stats.Errors)
	}
	leftovers, _ := filepath.Glob(filepath.Join(os.TempDir(), "argus-archive-*"))
	if len(leftovers) != 0 {
		t.Errorf("spooled archives left behind: %v", leftovers)
	}
}

func TestTarDetection(t *testing.T) {
	archive := tarOf(t, tarEntry{tar.Header{Name: "a.log"}, logLines("192.0.2", 20)})
	if !isTar(archive) {
		t.Fatal("tar not detected")
	}
	damaged := bytes.Clone(archive)
	damaged[0] ^= 1
	if isTar(damaged) {
		t.Error("header with a wrong checksum read as tar")
	}
	text := bytes.Repeat([]byte("x"), 600)
	copy(text[257:], "ustar")
	if isTar(text) || isTar(archive[:300]) {
		t.Error("text read as tar")
	}
}

// A sparse member reads as the extracted file would, holes included.
func TestSparseTarMember(t *testing.T) {
	if _, err := exec.LookPath("tar"); err != nil {
		t.Skip("tar is not installed")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "sparse.log")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	f.Write(logLines("192.0.2", 10))
	f.Seek(1<<20, io.SeekCurrent)
	f.Write(logLines("198.18.0", 10))
	f.Close()
	extracted, _ := os.ReadFile(path)
	cmd := exec.Command("tar", "-cSf", "sparse.tar", "sparse.log")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skip("tar -S failed:", string(out))
	}
	archive := fixtureAt(t, filepath.Join(dir, "sparse.tar"))
	if !bytes.Contains(archive, []byte("GNU.sparse")) && archive[156] != 'S' {
		t.Skip("tar stored the file without holes")
	}
	// The hole's NUL bytes join the first line after it into one line too
	// long to read.
	stats, got := read(t, nil, filepath.Join(dir, "sparse.tar"))
	if len(got) != 19 || stats.Files[1].Skipped != 1 || len(stats.Errors) != 0 || stats.Files[1].SHA256 != digest(extracted) {
		t.Errorf("%d requests, files %+v, errors %v", len(got), stats.Files, stats.Errors)
	}
}

func fixtureAt(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A tar archive is read once as a stream, from standard input or inside a
// compressed file, without temporary storage. Its bytes count against the
// expansion budget once.
func TestTarStream(t *testing.T) {
	dir := t.TempDir()
	web1, web2 := logLines("192.0.2", 300), logLines("198.18.0", 200)
	archive := tarOf(t,
		tarEntry{tar.Header{Name: "logs/access.log"}, web1},
		tarEntry{tar.Header{Name: "logs/inner.tar.gz"}, gz(tarOf(t, tarEntry{tar.Header{Name: "deep.log"}, web2}))},
	)
	t.Setenv("TMPDIR", filepath.Join(dir, "no-such-dir"))
	stats, got := read(t, bytes.NewReader(gz(archive)), "-")
	if len(got) != 500 || len(stats.Errors) != 0 || stats.Files[0].SHA256 != digest(gz(archive)) || stats.Files[0].Members != 2 {
		t.Fatalf("%d requests, files %+v, errors %v", len(got), stats.Files, stats.Errors)
	}
	// Named members, nested ones included, are found in one pass.
	path := filepath.Join(dir, "triage.tar.gz")
	os.WriteFile(path, gz(archive), 0o600)
	if _, got := read(t, nil, path+"!/logs/inner.tar.gz!/deep.log"); len(got) != 200 {
		t.Errorf("nested member: %d requests", len(got))
	}
	stats, _ = read(t, nil, path+"!/logs/missing.log")
	if len(stats.Errors) != 1 {
		t.Errorf("missing member: %v", stats.Errors)
	}
	// The stream's bytes count once: a budget below the archive's size
	// stops the read, one above it does not.
	for _, tc := range []struct {
		budget int64
		want   error
	}{{int64(len(archive)) / 2, errExpanded}, {int64(len(archive)) + 30000, nil}} {
		remaining := tc.budget
		u := inputUnit(context.Background(), Input{Path: path}, nil)
		o, err := openUnit(context.Background(), u, &remaining, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		_, err = o.archive.each(u, func(m unit) error {
			child, err := openUnit(context.Background(), m, &remaining, io.Discard)
			if err != nil {
				return err
			}
			defer child.close()
			if child.archive != nil {
				_, err := child.archive.each(m, func(unit) error { return nil })
				return err
			}
			return readText(context.Background(), child, &remaining, func([]byte, int64, int64) error { return nil }, nil)
		})
		o.close()
		if !errors.Is(err, tc.want) && err != tc.want {
			t.Errorf("budget %d: %v", tc.budget, err)
		}
	}
}

// A member of an archive that is also an input is read with the archive,
// a member named twice once, and the inputs keep their order.
func TestMemberInputs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "logs.zip")
	os.WriteFile(path, zipOf(t, member{"a.log", logLines("192.0.2", 10)}, member{"b.log", logLines("198.18.0", 10)}), 0o600)
	other := filepath.Join(dir, "other.log")
	os.WriteFile(other, logLines("203.0.113", 10), 0o600)
	files, err := Expand([]string{path + "!/b.log", other, path + "!/b.log", path + "!/a.log"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range files {
		got = append(got, filepath.ToSlash(strings.TrimPrefix(f.Path, dir+string(filepath.Separator))))
		if strings.Contains(f.Path, MemberSeparator) && (f.Archive == nil || f.Info != nil) {
			t.Errorf("%s: archive %v, info %v", f.Path, f.Archive, f.Info)
		}
	}
	if strings.Join(got, " ") != "logs.zip!/b.log other.log logs.zip!/a.log" {
		t.Errorf("inputs %v", got)
	}
	if files, _ := Expand([]string{path + "!/a.log", dir}); len(files) != 2 {
		t.Errorf("member of a scanned archive kept: %+v", files)
	}
}

// Progress moves through an archive's members, not only between inputs.
func TestArchiveProgress(t *testing.T) {
	dir := t.TempDir()
	var entries []tarEntry
	var members []member
	for i := 0; i < 4; i++ {
		data := logLines(fmt.Sprintf("192.0.%d", i), 9000)
		entries = append(entries, tarEntry{tar.Header{Name: fmt.Sprintf("m%d.log", i)}, data})
		members = append(members, member{fmt.Sprintf("m%d.log", i), data})
	}
	os.WriteFile(filepath.Join(dir, "logs.tar.gz"), gz(tarOf(t, entries...)), 0o600)
	os.WriteFile(filepath.Join(dir, "logs.zip"), zipOf(t, members...), 0o600)
	for _, name := range []string{"logs.tar.gz", "logs.zip"} {
		files, _ := Expand([]string{filepath.Join(dir, name)})
		var percents []int
		_, err := ReadSelected(context.Background(), files, nil, func(_, msg string) {
			var p int
			if _, err := fmt.Sscanf(msg, "%d%%", &p); err == nil {
				percents = append(percents, p)
			}
		}, Selection{}, func(Request) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		if len(percents) < 4 || percents[len(percents)-1] < 50 || !slices.IsSorted(percents) {
			t.Errorf("%s: progress %v", name, percents)
		}
	}
}
