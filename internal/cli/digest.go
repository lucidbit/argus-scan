package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/lucidbit/argus-scan/internal/report"
	"github.com/lucidbit/argus-scan/internal/safe"
)

// sumsName lists the digests of every file in a report directory.
const sumsName = "SHA256SUMS"

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// sha256sum marks a name holding a backslash or line break with a leading
// backslash and escapes those characters.
var (
	escapeName   = strings.NewReplacer(`\`, `\\`, "\n", `\n`, "\r", `\r`)
	unescapeName = strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\r`, "\r")
)

// sums writes digests in the format sha256sum -c reads.
func sums(outputs ...report.Output) func(io.Writer) error {
	return func(w io.Writer) error {
		for _, o := range outputs {
			prefix, name := "", o.Name
			if strings.ContainsAny(name, "\\\n\r") {
				prefix, name = `\`, escapeName.Replace(name)
			}
			if _, err := fmt.Fprintf(w, "%s%s  %s\n", prefix, o.SHA256, name); err != nil {
				return err
			}
		}
		return nil
	}
}

func digestFile(path string) string { return path + ".sha256" }

// sidecar records a single report's digest beside it, as NAME.sha256.
func sidecar(ctx context.Context, out report.Output, path string) error {
	_, err := save(ctx, digestFile(path), sums(out))
	return err
}

type listed struct{ digest, name string }

// readSums parses the sha256sum format, text or binary mode. Argus writes
// plain file names, so a path cannot reach outside the report.
func readSums(data []byte) ([]listed, error) {
	var out []listed
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		escaped := strings.HasPrefix(line, `\`)
		if escaped {
			line = line[1:]
		}
		digest, name, ok := strings.Cut(line, " ")
		if ok && (strings.HasPrefix(name, " ") || strings.HasPrefix(name, "*")) {
			name = name[1:]
		} else {
			ok = false
		}
		if _, err := hex.DecodeString(digest); !ok || err != nil || len(digest) != 64 {
			return nil, fmt.Errorf("line %d does not hold a SHA-256 digest and a file name", i+1)
		}
		if escaped {
			name = unescapeName.Replace(name)
		}
		if name == "" || name == "." || name == ".." || filepath.Base(name) != name || strings.Contains(name, "/") {
			return nil, fmt.Errorf("line %d names %s, which is not a file beside the list", i+1, safe.Text(name))
		}
		out = append(out, listed{strings.ToLower(digest), name})
	}
	if len(out) == 0 {
		return nil, errors.New("the digest list names no files")
	}
	return out, nil
}

// fileSHA256 hashes a regular file and reports any other kind of entry as
// changed.
func fileSHA256(ctx context.Context, path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", nil
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 1<<20)
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, err := f.Read(buf)
		h.Write(buf[:n])
		if errors.Is(err, io.EOF) {
			return hex.EncodeToString(h.Sum(nil)), nil
		}
		if err != nil {
			return "", err
		}
	}
}

// verify checks a report against the digests written with it: a report
// directory against its SHA256SUMS, a single file against NAME.sha256. It
// names each file that changed or went missing, and files added to a
// directory. Last it prints the digest that the report message showed, to
// compare with the case records: a digest list kept beside the report
// cannot show that nobody rewrote both.
func verify(ctx context.Context, args []string, out io.Writer) error {
	if len(args) != 2 || strings.HasPrefix(args[1], "-") {
		return errors.New("use argus verify REPORT with a report directory or file")
	}
	target := filepath.Clean(args[1])
	info, err := os.Stat(target)
	if err != nil {
		return err
	}
	dir, list, anchor := filepath.Dir(target), digestFile(target), target
	switch {
	case info.IsDir():
		dir, list = target, filepath.Join(target, sumsName)
		anchor = list
	case filepath.Base(target) == sumsName:
		list = target
	case strings.HasSuffix(target, ".sha256"):
		list, anchor = target, strings.TrimSuffix(target, ".sha256")
	}
	data, err := readList(list)
	if err != nil {
		return err
	}
	entries, err := readSums(data)
	if err != nil {
		return fmt.Errorf("%s: %w", safe.Text(list), err)
	}
	seen := map[string]bool{filepath.Base(list): true}
	failed := 0
	for _, e := range entries {
		seen[e.name] = true
		got, err := fileSHA256(ctx, filepath.Join(dir, e.name))
		state := "OK"
		switch {
		case errors.Is(err, os.ErrNotExist):
			state = "MISSING"
		case err != nil:
			return err
		case got != e.digest:
			state = "CHANGED"
		}
		if state != "OK" {
			failed++
		}
		if _, err := fmt.Fprintf(out, "%s: %s\n", safe.Text(e.name), state); err != nil {
			return err
		}
	}
	if info.IsDir() || filepath.Base(target) == sumsName {
		files, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, f := range files {
			if !seen[f.Name()] {
				failed++
				if _, err := fmt.Fprintf(out, "%s: NOT LISTED\n", safe.Text(f.Name())); err != nil {
					return err
				}
			}
		}
	}
	if sum, err := fileSHA256(ctx, anchor); err == nil && sum != "" {
		if _, err := fmt.Fprintf(out, "SHA-256 of %s: %s\n", safe.Text(anchor), sum); err != nil {
			return err
		}
	}
	if failed > 0 {
		return fmt.Errorf("verification failed for %s: the report changed after Argus wrote it", count(failed, "file"))
	}
	return nil
}

// readList reads a digest list, which Argus keeps small.
func readList(path string) ([]byte, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%s not found: verify a report directory or a file written with its digest", safe.Text(path))
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", safe.Text(path))
	}
	data, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err == nil && len(data) > 1<<20 {
		err = fmt.Errorf("%s is too large for a digest list", safe.Text(path))
	}
	return data, err
}
