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
}

// opened is a unit's text, or the archive it holds.
type opened struct {
	text    *bufio.Reader
	counted *countingReader
	archive archive
	close   func()
}

// archive lists the regular files of a zip or tar archive in archive order,
// as units below parent.
type archive interface {
	members(parent unit) ([]unit, error)
}

// openUnit opens a unit, passing its bytes through digest. A zip archive is
// read to the end so its digest is complete before its members.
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
	// A tar header needs 512 bytes. Look only at those already read, so that
	// an idle pipe with a few short lines does not block.
	head, _ := text.Peek(4)
	if text.Buffered() >= 512 {
		head, _ = text.Peek(512)
	}
	kind := ""
	switch {
	case isZip(head):
		kind = "zip"
	case isTar(head):
		kind = "tar"
	default:
		return &opened{text: text, counted: counted, close: func() { closeText(); raw.Close() }}, nil
	}
	if u.depth >= maxArchiveDepth {
		closeText()
		raw.Close()
		return nil, fmt.Errorf("archives nested more than %d deep", maxArchiveDepth)
	}
	data, size, cleanup, err := randomAccess(u, raw, br, text, counted, closeText, remaining)
	if err != nil {
		return nil, err
	}
	o := &opened{counted: counted, close: cleanup}
	switch kind {
	case "zip":
		z, err := zip.NewReader(data, size)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("reading zip archive: %w", err)
		}
		registerMethods(z)
		o.archive = zipArchive{z}
	case "tar":
		o.archive = tarArchive{data, size}
	}
	return o, ctx.Err()
}

// randomAccess gives an archive's bytes the random access that its members
// need. A file on disk is read in place after it is hashed. An archive
// inside a compressed stream or another archive is spooled to temporary
// storage, which counts against the expansion budget.
func randomAccess(u unit, raw io.ReadCloser, br, text *bufio.Reader, counted *countingReader, closeText func(), remaining *int64) (io.ReaderAt, int64, func(), error) {
	if u.disk != "" && text == br {
		if _, err := io.Copy(io.Discard, br); err != nil {
			raw.Close()
			return nil, 0, nil, err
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

func (z zipArchive) members(parent unit) ([]unit, error) {
	if len(z.File) > maxArchiveMembers {
		return nil, fmt.Errorf("archive has more than %d members", maxArchiveMembers)
	}
	var out []unit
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
		out = append(out, unit{path: parent.path + MemberSeparator + f.Name, name: parent.name + MemberSeparator + f.Name,
			size: int64(min(f.CompressedSize64, 1<<62)), open: open, depth: parent.depth + 1})
	}
	return out, nil
}

type tarArchive struct {
	data io.ReaderAt
	size int64
}

// members walks the tar headers. A regular member's bytes follow its header
// unchanged, so each member reads as a section of the archive. Links,
// directories and devices hold no log text.
func (t tarArchive) members(parent unit) ([]unit, error) {
	section := io.NewSectionReader(t.data, 0, t.size)
	tr := tar.NewReader(section)
	var out []unit
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, fmt.Errorf("reading tar archive: %w", err)
		}
		if !h.FileInfo().Mode().IsRegular() {
			continue
		}
		if len(out) >= maxArchiveMembers {
			return nil, fmt.Errorf("archive has more than %d members", maxArchiveMembers)
		}
		offset, err := section.Seek(0, io.SeekCurrent)
		if err != nil {
			return out, err
		}
		size, sparse := h.Size, h.Typeflag == tar.TypeGNUSparse || h.PAXRecords["GNU.sparse.map"] != "" || h.PAXRecords["GNU.sparse.major"] != ""
		open := func() (io.ReadCloser, error) {
			if sparse {
				return nil, errors.New("sparse archive members are not supported. Extract the archive first")
			}
			return io.NopCloser(io.NewSectionReader(t.data, offset, size)), nil
		}
		name := strings.TrimPrefix(h.Name, "./")
		out = append(out, unit{path: parent.path + MemberSeparator + name, name: parent.name + MemberSeparator + name,
			size: size, open: open, depth: parent.depth + 1})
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

// findMember walks a path through archive members, such as
// logs.zip!/inner.zip!/access.log, and returns the final member unopened.
// release closes the archives around it.
func findMember(ctx context.Context, in Input, stdin io.Reader, remaining *int64) (unit, func(), error) {
	outer, rest, _ := strings.Cut(in.Path, MemberSeparator)
	u := inputUnit(ctx, Input{Path: outer, Info: in.Info}, stdin)
	var parents []*opened
	release := func() {
		for i := len(parents) - 1; i >= 0; i-- {
			parents[i].close()
		}
	}
	for {
		o, err := openUnit(ctx, u, remaining, io.Discard)
		if err != nil {
			release()
			return unit{}, nil, err
		}
		parents = append(parents, o)
		if o.archive == nil {
			release()
			return unit{}, nil, errNotFound
		}
		list, err := o.archive.members(u)
		if err != nil {
			release()
			return unit{}, nil, err
		}
		// Match the longest member name, which can itself contain the
		// separator.
		var next *unit
		best := -1
		for i := range list {
			name := strings.TrimPrefix(list[i].path, u.path+MemberSeparator)
			if (rest == name || strings.HasPrefix(rest, name+MemberSeparator)) && len(name) > best {
				next, best = &list[i], len(name)
			}
		}
		if next == nil {
			release()
			return unit{}, nil, errNotFound
		}
		name := strings.TrimPrefix(next.path, u.path+MemberSeparator)
		if name == rest {
			return *next, release, nil
		}
		rest, u = strings.TrimPrefix(rest, name+MemberSeparator), *next
	}
}

// resolve opens the unit that a path names. Only that unit passes through
// digest.
func resolve(ctx context.Context, in Input, stdin io.Reader, remaining *int64, digest io.Writer) (*opened, error) {
	if !strings.Contains(in.Path, MemberSeparator) {
		return openUnit(ctx, inputUnit(ctx, in, stdin), remaining, digest)
	}
	u, release, err := findMember(ctx, in, stdin, remaining)
	if err != nil {
		return nil, err
	}
	o, err := openUnit(ctx, u, remaining, digest)
	if err != nil {
		release()
		return nil, err
	}
	inner := o.close
	o.close = func() { inner(); release() }
	return o, nil
}
