package logs

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
	// Members counts the files of an archive, which follow it in the list
	// with paths such as logs.zip!/access.log.
	Members  int    `json:"members,omitempty"`
	Headers  int    `json:"headers"`
	Skipped  int    `json:"skipped"`
	Path     string `json:"path"`
	Lines    int    `json:"lines"`
	Requests int    `json:"requests"`
	// archive marks an archive's own entry, which holds no records.
	archive bool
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
	// Archive is the file that holds a member path, such as logs.zip for
	// logs.zip!/access.log. Reports must not replace it either.
	Archive fs.FileInfo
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
		if outer, _, nested := strings.Cut(p, MemberSeparator); err != nil && nested {
			// An archive member, read when the scan reaches it. Members of
			// one archive are not aliases of each other.
			archive, err := os.Stat(outer)
			if err != nil || !archive.Mode().IsRegular() {
				return nil, fmt.Errorf("cannot open %s: %s is not a readable file", p, outer)
			}
			files = append(files, Input{Path: p, Archive: archive})
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("cannot open %s: %w", p, err)
		}
		if !info.IsDir() {
			if !info.Mode().IsRegular() {
				return nil, fmt.Errorf("%s is not a regular file", p)
			}
			add(Input{Path: p, Info: info})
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
				add(Input{Path: path, Info: stat, Err: err})
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	// A member is read with its archive when the archive is an input too,
	// and a member named twice is read once.
	var whole []fs.FileInfo
	for _, in := range files {
		if in.Info != nil {
			whole = append(whole, in.Info)
		}
	}
	named := map[string]bool{}
	files = slices.DeleteFunc(files, func(in Input) bool {
		if in.Archive == nil {
			return false
		}
		if named[in.Path] || slices.ContainsFunc(whole, func(f fs.FileInfo) bool { return os.SameFile(f, in.Archive) }) {
			return true
		}
		named[in.Path] = true
		return false
	})
	return files, nil
}

// LogFiles counts the files read for records: inputs and archive members,
// but not the archives that hold them.
func (s Stats) LogFiles() int {
	n := 0
	for _, f := range s.Files {
		if !f.archive {
			n++
		}
	}
	return n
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
	// A named member counts as its archive, which progress moves through.
	size := func(in Input) int64 {
		switch {
		case in.Info != nil:
			return in.Info.Size()
		case in.Archive != nil:
			return in.Archive.Size()
		}
		return 0
	}
	basePaths := map[string]string{}
	for _, input := range files {
		total += size(input)
		base := filepath.Base(input.Path)
		if other, seen := basePaths[base]; seen && other != input.Path {
			basePaths[base] = ""
		} else {
			basePaths[base] = input.Path
		}
	}
	// Progress through an archive follows its bytes: the position of a tar
	// stream, or of the zip member being read.
	var outer struct {
		stream, member *countingReader
		at             unit
	}
	position := func(u unit, offset int64) int64 {
		switch {
		case u.depth == 0:
			return offset
		case outer.stream != nil:
			return outer.stream.n
		case outer.member != nil && outer.at.span[1] > outer.at.span[0]:
			read := outer.at.span[1] - outer.at.span[0]
			if outer.at.unpacked > 0 {
				read = int64(float64(read) * min(1, float64(outer.member.n)/float64(outer.at.unpacked)))
			}
			return outer.at.span[0] + read
		}
		return 0
	}
	var visit func(u unit) error
	visit = func(u unit) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := safe.Text(u.name)
		f := FileStats{Path: safe.Text(u.path)}
		update := func(offset int64) {
			if progress == nil {
				return
			}
			msg := name
			if total > 0 && u.path != "-" {
				percent := min(100, int(100*float64(done+position(u, offset))/float64(total)))
				msg = fmt.Sprintf("%d%% of %s", percent, name)
				if len(files) > 1 {
					msg = fmt.Sprintf("%d%% of %s files (now %s)", percent, safe.Count(len(files)), name)
				}
			}
			progress("Reading", fmt.Sprintf("%s, %s lines so far", msg, safe.Count(stats.Lines+f.Lines)))
		}
		update(0)
		hash := sha256.New()
		o, err := openUnit(ctx, u, &remaining, hash)
		if errors.Is(err, errExpanded) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			stats.Errors[f.Path] = safe.Text(err.Error())
			stats.Files = append(stats.Files, f)
			return nil
		}
		defer o.close()
		switch {
		case u.depth == 0:
			outer.stream, outer.member = nil, nil
			if _, ok := o.archive.(tarArchive); ok {
				outer.stream = o.counted
			}
		case u.depth == 1 && outer.stream == nil:
			outer.member, outer.at = o.counted, u
		}
		if o.archive != nil {
			// The archive's own entry precedes its members. Its digest and
			// member count are known once every member is read.
			index := len(stats.Files)
			f.archive = true
			stats.Files = append(stats.Files, f)
			var fatal error
			n, err := o.archive.each(u, func(m unit) error {
				fatal = visit(m)
				return fatal
			})
			if fatal != nil {
				return fatal
			}
			if err == nil {
				err = o.drain()
			}
			if errors.Is(err, errExpanded) || ctx.Err() != nil {
				return errors.Join(err, ctx.Err())
			}
			stats.Files[index].Members = n
			if err != nil {
				stats.Errors[f.Path] = safe.Text(err.Error())
			} else {
				stats.Files[index].SHA256 = fmt.Sprintf("%x", hash.Sum(nil))
			}
			return nil
		}
		fileNumber := len(stats.Files) + 1
		parser := Parser{required: sel.Format}
		var latest time.Time
		pipeline := newParsePipeline(&parser, func(parsed parsedLine) error {
			r, format := parsed.request, parsed.format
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
			r.Offset = parsed.start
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
			r.File, r.Line, r.FileNumber = name, parsed.line, fileNumber
			if sel.SeparateFiles {
				r.Scope = fmt.Sprintf("%d\x00%s", r.FileNumber, r.Scope)
			}
			cal.observe(&r, &stats, sel.SeparateFiles)
			f.Requests++
			r.InputOrder = stats.Requests + f.Requests
			return accept(r)
		})
		err = readText(ctx, o, &remaining, func(line []byte, offset, start int64) error {
			f.Lines++
			if f.Lines%4096 == 0 {
				update(offset)
			}
			return pipeline.add(string(line), f.Lines, start)
		}, pipeline.flush)
		// Every line read is handled before the file's counts are final.
		fatal := pipeline.finish()
		if errors.Is(err, errExpanded) {
			return err
		}
		if fatal != nil {
			return fatal
		}
		if ctx.Err() != nil {
			return ctx.Err()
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
		return nil
	}
	for _, input := range files {
		if input.Err != nil {
			stats.Errors[safe.Text(input.Path)] = safe.Text(input.Err.Error())
			stats.Files = append(stats.Files, FileStats{Path: safe.Text(input.Path)})
			continue
		}
		u := inputUnit(ctx, input, stdin)
		u.name = filepath.Base(input.Path)
		if input.Path == "-" {
			u.name = "<stdin>"
		} else if basePaths[u.name] == "" {
			u.name = input.Path
		}
		var err error
		outer.stream, outer.member = nil, nil
		if strings.Contains(input.Path, MemberSeparator) {
			// A named member is read alone, as its own source.
			var fatal error
			err = withMember(ctx, input, stdin, &remaining, func(m unit) error {
				m.path, m.name = input.Path, input.Path
				fatal = visit(m)
				return fatal
			})
			if err != nil && fatal == nil {
				if errors.Is(err, errExpanded) || ctx.Err() != nil {
					return stats, errors.Join(err, ctx.Err())
				}
				stats.Errors[safe.Text(input.Path)] = safe.Text(err.Error())
				stats.Files = append(stats.Files, FileStats{Path: safe.Text(input.Path)})
				err = nil
			}
		} else {
			err = visit(u)
		}
		if err != nil {
			return stats, err
		}
		done += size(input)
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
	return withOpened(ctx, in, stdin, remaining, digest, func(_ unit, o *opened) error {
		if o.archive != nil {
			return errors.New("this is an archive. Name a member, such as " + safe.Text(in.Path) + MemberSeparator + "access.log")
		}
		return readText(ctx, o, remaining, consume, nil)
	})
}

// StdinReader lets the CLI cancel a blocking read on process stdin.
// Close the returned reader when the scan or interactive prompt ends.
func StdinReader(ctx context.Context, stdin io.Reader) io.ReadCloser {
	if _, ok := stdin.(*os.File); !ok || ctx.Done() == nil {
		return io.NopCloser(stdin)
	}
	// A blocking OS read on a pipe cannot always be interrupted by closing
	// the descriptor. Allow cancellation to reach the sorter even while the
	// producer is idle. Only the CLI owns real stdin.
	reader, writer := io.Pipe()
	stop := context.AfterFunc(ctx, func() { reader.CloseWithError(ctx.Err()) })
	go func() {
		_, err := io.Copy(writer, stdin)
		writer.CloseWithError(err)
	}()
	return readCloser{reader, func() error { stop(); return reader.Close() }}
}

type readCloser struct {
	io.Reader
	close func() error
}

func (r readCloser) Close() error { return r.close() }

// readText passes the lines of an opened unit to consume with the raw
// bytes read so far and the decompressed offset of the line. idle, if not
// nil, runs before a read that may block, such as on an idle pipe.
func readText(ctx context.Context, o *opened, remaining *int64, consume func([]byte, int64, int64) error, idle func() error) error {
	reader := o.text
	if o.budgeted {
		// The archive stream already counts these bytes.
		local := *remaining
		remaining = &local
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
	return lines(ctx, reader, remaining, idle, func(p []byte) error {
		err := consume(p, o.counted.n, start)
		start = initial - *remaining
		return err
	})
}

// Drain a long physical line in bounded chunks, recording exactly one
// skipped line. Never parse the tail as another observation.
func lines(ctx context.Context, r *bufio.Reader, remaining *int64, idle func() error, consume func([]byte) error) error {
	var buf []byte
	var over bool
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if idle != nil && r.Buffered() == 0 {
			if err := idle(); err != nil {
				return err
			}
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
