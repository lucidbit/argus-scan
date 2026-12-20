package logs

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/lucidbit/argus-scan/internal/xz"
	"github.com/lucidbit/argus-scan/internal/zstd"
)

// MemberSeparator joins an archive's path and a member's name, as in
// logs.zip!/web1/access.log.
const MemberSeparator = "!/"

// Bounds of archive reading. Nested archives are spooled to temporary
// storage, which counts against the expansion budget.
const (
	maxArchiveDepth   = 4
	maxArchiveMembers = 10000
)

var errNotFound = errors.New("no such archive member")

// compression names the format that the first bytes of a stream show.
func compression(head []byte) string {
	switch {
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		return "gzip"
	case bytes.HasPrefix(head, []byte("BZh")):
		return "bzip2"
	case bytes.HasPrefix(head, []byte{0xFD, '7', 'z', 'X', 'Z', 0}):
		return "xz"
	case bytes.HasPrefix(head, []byte{0x28, 0xB5, 0x2F, 0xFD}),
		len(head) >= 4 && head[0]&0xF0 == 0x50 && bytes.Equal(head[1:4], []byte{0x2A, 0x4D, 0x18}):
		return "zstd"
	}
	return ""
}

func isZip(head []byte) bool {
	return bytes.HasPrefix(head, []byte("PK\x03\x04")) || bytes.HasPrefix(head, []byte("PK\x05\x06"))
}

// isTar reports a POSIX or GNU tar header: the ustar magic and a matching
// header checksum, so that no text file passes for one.
func isTar(head []byte) bool {
	if len(head) < 512 || !bytes.Equal(head[257:262], []byte("ustar")) {
		return false
	}
	field := bytes.TrimRight(bytes.TrimSpace(head[148:156]), "\x00")
	want := int64(0)
	for _, c := range bytes.TrimSpace(field) {
		if c < '0' || c > '7' {
			return false
		}
		want = want*8 + int64(c-'0')
	}
	sum := int64(0)
	for i, c := range head[:512] {
		if i >= 148 && i < 156 {
			c = ' '
		}
		sum += int64(c)
	}
	return len(field) > 0 && sum == want
}

// decompress returns the text of a stream, decompressing it when its first
// bytes show a known format.
func decompress(r *bufio.Reader) (*bufio.Reader, func(), error) {
	head, _ := r.Peek(6)
	var d io.Reader
	closer := func() {}
	switch compression(head) {
	case "gzip":
		zr, err := gzip.NewReader(r)
		if err != nil {
			return nil, nil, err
		}
		d, closer = zr, func() { zr.Close() }
	case "bzip2":
		d = bzip2.NewReader(r)
	case "xz":
		zr, err := xz.NewReader(r)
		if err != nil {
			return nil, nil, err
		}
		d = zr
	case "zstd":
		zr, err := zstd.NewReader(r)
		if err != nil {
			return nil, nil, err
		}
		d = zr
	default:
		return r, closer, nil
	}
	return bufio.NewReaderSize(d, 64<<10), closer, nil
}

// unit is one readable input: a file, standard input or an archive member.
type unit struct {
	path, name string
	// disk is set for a file, which a zip archive is read from in place.
	disk  string
	size  int64
	open  func() (io.ReadCloser, error)
	depth int
	// streamed marks a tar member, whose bytes count against the expansion
	// budget as the archive stream is read.
	streamed bool
	// span is where a zip member's compressed data lies in its archive,
	// and unpacked its size once decompressed, for progress.
	span     [2]int64
	unpacked int64
}

// opened is a unit's text, or the archive it holds.
type opened struct {
	text    *bufio.Reader
	counted *countingReader
	archive archive
	// rest is what remains of an archive stream after its last member.
	rest  io.Reader
	close func()
	// budgeted text already counted against the expansion budget.
	budgeted bool
}

// drain reads an archive to its end, so that its digest covers every byte
// and a compressed stream's own check runs.
func (o *opened) drain() error {
	if o.rest != nil {
		if _, err := io.Copy(io.Discard, o.rest); err != nil {
			return err
		}
	}
	_, err := io.Copy(io.Discard, o.counted)
	return err
}

// archive is the regular files of a zip or tar archive. each passes them to
// visit in archive order, as units below parent, and returns how many it
// passed. A member can be read only until visit returns.
type archive interface {
	each(parent unit, visit func(unit) error) (int, error)
}

// openUnit opens a unit, passing its bytes through digest. A zip archive is
// read to the end before its members, which it reads in place or from
// temporary storage. A tar archive is read once, as a stream.
func openUnit(ctx context.Context, u unit, remaining *int64, digest io.Writer) (*opened, error) {
	raw, err := u.open()
	if err != nil {
		return nil, err
	}
	counted := &countingReader{Reader: io.TeeReader(raw, digest)}
	br := bufio.NewReaderSize(counted, 64<<10)
	text, closeText, err := decompress(br)
	if err != nil {
		raw.Close()
		return nil, err
	}
	closeAll := func() { closeText(); raw.Close() }
	kind := ""
	switch head := peekHead(text); {
	case isZip(head):
		kind = "zip"
	case isTar(head):
		kind = "tar"
	default:
		return &opened{text: text, counted: counted, close: closeAll, budgeted: u.streamed && text == br}, nil
	}
	if u.depth >= maxArchiveDepth {
		closeAll()
		return nil, fmt.Errorf("archives nested more than %d deep", maxArchiveDepth)
	}
	if kind == "tar" {
		stream := &budgetReader{r: text, remaining: remaining}
		return &opened{counted: counted, archive: tarArchive{stream}, rest: stream, close: closeAll}, ctx.Err()
	}
	data, size, cleanup, err := randomAccess(u, raw, br, text, counted, closeText, remaining, digest != io.Discard)
	if err != nil {
		return nil, err
	}
	z, err := zip.NewReader(data, size)
	if errors.Is(err, zip.ErrFormat) {
		err = fmt.Errorf("%w. A ZIP keeps its directory at the end, so a truncated or damaged archive must be repaired first, for example with zip -FF", err)
	}
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("reading zip archive: %w", err)
	}
	registerMethods(z)
	return &opened{counted: counted, archive: zipArchive{z}, close: cleanup}, ctx.Err()
}

// peekHead returns the first bytes of a stream, enough to recognize an
// archive. A tar header needs 512 bytes, but text from an idle pipe must not
// block on them: wait for more only when the bytes already read are binary.
func peekHead(text *bufio.Reader) []byte {
	head, _ := text.Peek(4)
	if n := text.Buffered(); n >= 512 {
		head, _ = text.Peek(512)
	} else if b, _ := text.Peek(n); bytes.IndexByte(b, 0) >= 0 {
		head, _ = text.Peek(512)
	}
	return head
}

// budgetReader counts the bytes of an archive stream against the expansion
// budget: its members, headers and padding.
type budgetReader struct {
	r         io.Reader
	remaining *int64
}

func (b *budgetReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	*b.remaining -= int64(n)
	if *b.remaining < 0 {
		return n, errExpanded
	}
	return n, err
}

// randomAccess gives a zip archive's bytes the random access that its
// members need. A file on disk is read in place, after it is hashed when
// its digest is recorded. An archive inside a compressed stream or another
// archive is spooled to temporary storage, which counts against the
// expansion budget.
func randomAccess(u unit, raw io.ReadCloser, br, text *bufio.Reader, counted *countingReader, closeText func(), remaining *int64, hashed bool) (io.ReaderAt, int64, func(), error) {
	if u.disk != "" && text == br {
		if hashed {
			if _, err := io.Copy(io.Discard, br); err != nil {
				raw.Close()
				return nil, 0, nil, err
			}
		}
		file, ok := raw.(*os.File)
		if !ok {
			raw.Close()
			return nil, 0, nil, errors.New("archive is not a file")
		}
		info, err := file.Stat()
		if err != nil {
			raw.Close()
			return nil, 0, nil, err
		}
		return file, info.Size(), func() { raw.Close() }, nil
	}
	spool, err := os.CreateTemp("", "argus-archive-*")
	if err != nil {
		closeText()
		raw.Close()
		return nil, 0, nil, err
	}
	cleanup := func() {
		spool.Close()
		os.Remove(spool.Name())
		closeText()
		raw.Close()
	}
	n, err := io.Copy(spool, io.LimitReader(text, *remaining+1))
	if err == nil {
		// Hash any bytes after the compressed stream too.
		_, err = io.Copy(io.Discard, counted)
	}
	*remaining -= n
	if err != nil || *remaining < 0 {
		cleanup()
		if *remaining < 0 {
			return nil, 0, nil, errExpanded
		}
		return nil, 0, nil, err
	}
	return spool, n, cleanup, nil
}

// Zip compression methods beyond the store and deflate that archive/zip
// reads.
const (
	zipBzip2 = 12
	zipZstd  = 93
	zipXZ    = 95
)

type failed struct{ err error }

func (f failed) Read([]byte) (int, error) { return 0, f.err }
func (f failed) Close() error             { return nil }

func registerMethods(z *zip.Reader) {
	z.RegisterDecompressor(zipBzip2, func(r io.Reader) io.ReadCloser { return io.NopCloser(bzip2.NewReader(r)) })
	z.RegisterDecompressor(zipZstd, func(r io.Reader) io.ReadCloser {
		d, err := zstd.NewReader(r)
		if err != nil {
			return failed{err}
		}
		return io.NopCloser(d)
	})
	z.RegisterDecompressor(zipXZ, func(r io.Reader) io.ReadCloser {
		d, err := xz.NewReader(r)
		if err != nil {
			return failed{err}
		}
		return io.NopCloser(d)
	})
}

type zipArchive struct{ *zip.Reader }

func (z zipArchive) each(parent unit, visit func(unit) error) (int, error) {
	if len(z.File) > maxArchiveMembers {
		return 0, fmt.Errorf("archive has more than %d members", maxArchiveMembers)
	}
	n := 0
	for _, f := range z.File {
		mode := f.Mode()
		if mode.IsDir() || !mode.IsRegular() || strings.HasSuffix(f.Name, "/") {
			continue
		}
		f := f
		open := func() (io.ReadCloser, error) {
			if f.Flags&0x1 != 0 {
				return nil, errors.New("encrypted archive members are not supported. Decrypt the archive first")
			}
			r, err := f.Open()
			if errors.Is(err, zip.ErrAlgorithm) {
				return nil, fmt.Errorf("unsupported compression method %d in archive member", f.Method)
			}
			return r, err
		}
		n++
		m := unit{path: parent.path + MemberSeparator + f.Name, name: parent.name + MemberSeparator + f.Name,
			size: int64(min(f.CompressedSize64, 1<<62)), open: open, depth: parent.depth + 1, unpacked: int64(min(f.UncompressedSize64, 1<<62))}
		if at, err := f.DataOffset(); err == nil {
			m.span = [2]int64{at, at + m.size}
		}
		if err := visit(m); err != nil {
			return n, err
		}
	}
	return n, nil
}

// tarArchive reads a tar stream once, in order. Each regular member reads
// as the extracted file would, sparse files included. Links, directories
// and devices hold no log text.
type tarArchive struct{ stream io.Reader }

func (t tarArchive) each(parent unit, visit func(unit) error) (int, error) {
	tr := tar.NewReader(t.stream)
	n := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			if errors.Is(err, errExpanded) {
				return n, err
			}
			return n, fmt.Errorf("reading tar archive: %w", err)
		}
		if !h.FileInfo().Mode().IsRegular() {
			continue
		}
		if n == maxArchiveMembers {
			return n, fmt.Errorf("archive has more than %d members", maxArchiveMembers)
		}
		n++
		// GNU tar -P keeps a leading slash. Members read the same either way.
		name := strings.TrimLeft(strings.TrimPrefix(h.Name, "./"), "/")
		if err := visit(unit{path: parent.path + MemberSeparator + name, name: parent.name + MemberSeparator + name,
			size: h.Size, open: func() (io.ReadCloser, error) { return io.NopCloser(tr), nil }, depth: parent.depth + 1, streamed: true}); err != nil {
			return n, err
		}
	}
}

// inputUnit makes the unit of an input. Standard input is wrapped so that
// cancellation reaches an idle pipe.
func inputUnit(ctx context.Context, in Input, stdin io.Reader) unit {
	u := unit{path: in.Path, name: in.Path}
	if in.Info != nil {
		u.size = in.Info.Size()
	}
	switch {
	case in.Path == "-":
		u.open = func() (io.ReadCloser, error) { return stdinReader(ctx, stdin), nil }
	default:
		u.disk = in.Path
		u.open = func() (io.ReadCloser, error) { return os.Open(in.Path) }
	}
	return u
}

// errStop ends a walk through an archive once the member is found.
var errStop = errors.New("member found")

// withMember walks a path through archive members, such as
// logs.zip!/inner.tar.gz!/access.log, and passes the final member, not yet
// opened, to fn while the archives around it are open. When a member name
// itself contains the separator, the first member in archive order that
// leads to the path wins.
func withMember(ctx context.Context, in Input, stdin io.Reader, remaining *int64, fn func(unit) error) error {
	outer, rest, _ := strings.Cut(in.Path, MemberSeparator)
	return descend(ctx, inputUnit(ctx, Input{Path: outer, Info: in.Info}, stdin), rest, remaining, fn)
}

func descend(ctx context.Context, u unit, rest string, remaining *int64, fn func(unit) error) error {
	o, err := openUnit(ctx, u, remaining, io.Discard)
	if err != nil {
		return err
	}
	defer o.close()
	if o.archive == nil {
		return errNotFound
	}
	found := false
	_, err = o.archive.each(u, func(m unit) error {
		name := strings.TrimPrefix(m.path, u.path+MemberSeparator)
		if name == rest {
			found = true
			if err := fn(m); err != nil {
				return err
			}
			return errStop
		}
		inner, ok := strings.CutPrefix(rest, name+MemberSeparator)
		if !ok {
			return nil
		}
		switch err := descend(ctx, m, inner, remaining, fn); {
		case err == nil:
			found = true
			return errStop
		case errors.Is(err, errNotFound):
			// Another member may lead to the path.
			return nil
		default:
			return err
		}
	})
	if errors.Is(err, errStop) {
		err = nil
	}
	if err == nil && !found {
		err = errNotFound
	}
	return err
}

// withOpened opens the unit that a path names and passes it to fn. Only that
// unit passes through digest.
func withOpened(ctx context.Context, in Input, stdin io.Reader, remaining *int64, digest io.Writer, fn func(unit, *opened) error) error {
	open := func(u unit) error {
		o, err := openUnit(ctx, u, remaining, digest)
		if err != nil {
			return err
		}
		defer o.close()
		return fn(u, o)
	}
	if !strings.Contains(in.Path, MemberSeparator) {
		return open(inputUnit(ctx, in, stdin))
	}
	return withMember(ctx, in, stdin, remaining, open)
}
