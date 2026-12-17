package logs

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/lucidbit/argus-scan/internal/safe"
)

const (
	MaxLine           = 1 << 20
	maxExpanded int64 = 64 << 30
)

var errExpanded = errors.New("input exceeds 64 GiB after decompression")

type FileStats struct {
	Excluded int    `json:"excluded"`
	SHA256   string `json:"sha256,omitempty"`
	Headers  int    `json:"headers"`
	Skipped  int    `json:"skipped"`
	Path     string `json:"path"`
	Lines    int    `json:"lines"`
	Requests int    `json:"requests"`
}

type Stats struct {
	Coverage
	Allowed       int               `json:"allowed_observations"`
	Observations  int               `json:"observations"`
	Formats       map[string]int    `json:"formats"`
	Skipped       int               `json:"skipped"`
	MissingAgent  int               `json:"missing_user_agent"`
	MissingStatus int               `json:"missing_status"`
	MissingSize   int               `json:"missing_size"`
	MissingHost   int               `json:"missing_host"`
	Files         []FileStats       `json:"files"`
	Unread        []string          `json:"unread"`
	Errors        map[string]string `json:"errors"`
	Requests      int               `json:"requests"`
	Lines         int               `json:"-"`
}

type Input struct {
	Path string
	Info fs.FileInfo
	Err  error
}

// Expand fixes the input set before scanning. Directory symlinks are not
// followed. Explicit paths, including links to regular files, are allowed.
func Expand(paths []string) ([]Input, error) {
	var files []Input
	// Skip input aliases before any detector can count them. File size
	// and modification time narrow the search. Only SameFile proves identity.
	type stamp struct{ size, modified int64 }
	seen := make(map[stamp][]fs.FileInfo)
	add := func(in Input) {
		if in.Info != nil && in.Err == nil {
			k := stamp{in.Info.Size(), in.Info.ModTime().UnixNano()}
			for _, other := range seen[k] {
				if os.SameFile(other, in.Info) {
					return
				}
			}
			seen[k] = append(seen[k], in.Info)
		}
		files = append(files, in)
	}
	for _, p := range paths {
		if p == "-" {
			files = append(files, Input{Path: p})
			continue
		}
		info, err := os.Stat(p)
		if err != nil {
			return nil, fmt.Errorf("cannot open %s: %w", p, err)
		}
		if !info.IsDir() {
			if !info.Mode().IsRegular() {
				return nil, fmt.Errorf("%s is not a regular file", p)
			}
			add(Input{p, info, nil})
			continue
		}
		// Follow a directory explicitly named by the user once. Do not
		// follow directory links discovered while walking the tree.
		if link, err := os.Lstat(p); err == nil && link.Mode()&os.ModeSymlink != 0 {
			p, err = filepath.EvalSymlinks(p)
			if err != nil {
				return nil, err
			}
		}
		err = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				files = append(files, Input{Path: path, Err: err})
				return nil
			}
			if d.IsDir() {
				return nil
			}
			stat, err := os.Stat(path)
			if err != nil || stat.Mode().IsRegular() {
				add(Input{path, stat, err})
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return files, nil
}

type Progress func(stage, message string)
type countingReader struct {
	io.Reader
	n int64
}

func (r *countingReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.n += int64(n)
	return n, err
}

func Read(ctx context.Context, files []Input, stdin io.Reader, progress Progress, accept func(Request) error) (Stats, error) {
	return ReadSelected(ctx, files, stdin, progress, Selection{}, accept)
}

func ReadSelected(ctx context.Context, files []Input, stdin io.Reader, progress Progress, sel Selection, accept func(Request) error) (Stats, error) {
	var cal calendars
	stats := Stats{Formats: map[string]int{}, Files: []FileStats{}, Unread: []string{}, Errors: map[string]string{}}
	remaining := maxExpanded
	var total, done int64
	basePaths := map[string]string{}
	for _, input := range files {
		if input.Info != nil {
			total += input.Info.Size()
		}
		base := filepath.Base(input.Path)
		if other, seen := basePaths[base]; seen && other != input.Path {
			basePaths[base] = ""
		} else {
			basePaths[base] = input.Path
		}
	}
	for fileIndex, input := range files {
		if err := ctx.Err(); err != nil {
			return stats, err
		}
		name := filepath.Base(input.Path)
		if input.Path == "-" {
			name = "<stdin>"
		} else if basePaths[name] == "" {
			name = input.Path
		}
		name = safe.Text(name)
		f := FileStats{Path: safe.Text(input.Path)}
		update := func(offset int64) {
			if progress == nil {
				return
			}
			msg := name
			if total > 0 && input.Path != "-" {
				percent := min(100, int(100*float64(done+offset)/float64(total)))
				msg = fmt.Sprintf("%d%% of %s", percent, name)
				if len(files) > 1 {
					msg = fmt.Sprintf("%d%% of %s files (now %s)", percent, safe.Count(len(files)), name)
				}
			}
			progress("Reading", fmt.Sprintf("%s, %s lines so far", msg, safe.Count(stats.Lines+f.Lines)))
		}
		update(0)
		var fatal error
		parser := Parser{required: sel.Format}
		var latest time.Time
		hash := sha256.New()
		err := readHashed(ctx, input, stdin, &remaining, hash, func(line []byte, offset, start int64) error {
			f.Lines++
			if f.Lines%4096 == 0 {
				update(offset)
			}
			r, format := parser.Parse(string(line))
			if format == "header" {
				f.Headers++
				return nil
			}
			if format == "" || sel.Format != "" && format != sel.Format {
				f.Skipped++
				stats.Skipped++
				return nil
			}
			if !sel.accepts(&r) {
				stats.Excluded++
				f.Excluded++
				return nil
			}
			peer := r.IP
			if !sel.resolve(&r) {
				stats.Unresolved++
			}
			if r.IP != peer {
				stats.Derived++
			}
			if latest.Sub(r.Time) > 5*time.Minute {
				stats.Late++
			}
			if r.Time.After(latest) {
				latest = r.Time
			}
			r.Offset = start
			stats.Formats[format]++
			if r.Client() == "-" {
				stats.MissingAgent++
			}
			if r.Status < 0 {
				stats.MissingStatus++
			}
			if r.Size < 0 {
				stats.MissingSize++
			}
			if r.Host == "" {
				stats.MissingHost++
			}
			if r.Point != "" || r.Host != "" {
				r.Scope = r.Point + "|" + r.Host
			}
			r.File, r.Line, r.FileNumber = name, f.Lines, fileIndex+1
			if sel.SeparateFiles {
				r.Scope = fmt.Sprintf("%d\x00%s", r.FileNumber, r.Scope)
			}
			cal.observe(&r, &stats, sel.SeparateFiles)
			f.Requests++
			r.InputOrder = stats.Requests + f.Requests
			fatal = accept(r)
			return fatal
		})
		if errors.Is(err, errExpanded) {
			return stats, err
		}
		if fatal != nil {
			return stats, fatal
		}
		if ctx.Err() != nil {
			return stats, ctx.Err()
		}
		if err != nil {
			stats.Errors[f.Path] = safe.Text(err.Error())
		} else {
			f.SHA256 = fmt.Sprintf("%x", hash.Sum(nil))
		}
		if f.Requests == 0 && f.Skipped > 0 {
			stats.Unread = append(stats.Unread, f.Path)
		}
		stats.Files = append(stats.Files, f)
		stats.Requests += f.Requests
		stats.Lines += f.Lines
		if input.Info != nil {
			done += input.Info.Size()
		}
	}
	stats.Observations = stats.Requests
	cal.finish(&stats, sel)
	return stats, nil
}

func readFile(ctx context.Context, in Input, stdin io.Reader, remaining *int64, consume func([]byte, int64) error) error {
	return readHashed(ctx, in, stdin, remaining, io.Discard, func(line []byte, offset, _ int64) error { return consume(line, offset) })
}

func readHashed(ctx context.Context, in Input, stdin io.Reader, remaining *int64, digest io.Writer, consume func([]byte, int64, int64) error) error {
	if in.Err != nil {
		return in.Err
	}
	src := stdin
	if in.Path != "-" {
		fh, err := os.Open(in.Path)
		if err != nil {
			return err
		}
		defer fh.Close()
		src = fh
	} else if _, ok := stdin.(*os.File); ok && ctx.Done() != nil {
		// A blocking OS read on a pipe cannot always be interrupted by
		// closing the descriptor. Allow cancellation to reach the sorter
		// even while the producer is idle. Only the CLI owns real stdin.
		reader, writer := io.Pipe()
		defer reader.Close()
		stop := context.AfterFunc(ctx, func() { reader.CloseWithError(ctx.Err()) })
		defer stop()
		go func() {
			_, err := io.Copy(writer, stdin)
			writer.CloseWithError(err)
		}()
		src = reader
	}
	counted := &countingReader{Reader: io.TeeReader(src, digest)}
	reader := bufio.NewReaderSize(counted, 64<<10)
	if head, _ := reader.Peek(2); bytes.Equal(head, []byte{0x1f, 0x8b}) {
		zr, err := gzip.NewReader(reader)
		if err != nil {
			return err
		}
		defer zr.Close()
		reader = bufio.NewReaderSize(zr, 64<<10)
	} else if head, _ := reader.Peek(3); string(head) == "BZh" {
		reader = bufio.NewReaderSize(bzip2.NewReader(reader), 64<<10)
	}
	initial := *remaining
	if head, _ := reader.Peek(3); bytes.Equal(head, []byte{0xef, 0xbb, 0xbf}) {
		reader.Discard(3)
		*remaining -= 3
		if *remaining < 0 {
			return errExpanded
		}
	}
	start := initial - *remaining
	return lines(ctx, reader, remaining, func(p []byte) error {
		err := consume(p, counted.n, start)
		start = initial - *remaining
		return err
	})
}

// Drain a long physical line in bounded chunks, recording exactly one
// skipped line. Never parse the tail as another observation.
func lines(ctx context.Context, r *bufio.Reader, remaining *int64, consume func([]byte) error) error {
	var buf []byte
	var over bool
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		chunk, err := r.ReadSlice('\n')
		*remaining -= int64(len(chunk))
		if *remaining < 0 {
			return errExpanded
		}
		if len(buf)+len(chunk) > MaxLine {
			over = true
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			if !over {
				buf = append(buf, chunk...)
			}
			continue
		}
		if over || len(buf)+len(chunk) > 0 {
			if over {
				chunk = nil
			} else if len(buf) > 0 {
				chunk = append(buf, chunk...)
			}
			if e := consume(bytes.TrimRight(chunk, "\r\n")); e != nil {
				return e
			}
			buf = buf[:0]
			over = false
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
