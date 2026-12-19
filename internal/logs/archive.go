package logs

import (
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
	archive *zip.Reader
	close   func()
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
	head, _ := text.Peek(4)
	if !isZip(head) {
		return &opened{text: text, counted: counted, close: func() { closeText(); raw.Close() }}, nil
	}
	if u.depth >= maxArchiveDepth {
		closeText()
		raw.Close()
		return nil, fmt.Errorf("archives nested more than %d deep", maxArchiveDepth)
	}
	o := &opened{counted: counted}
	if u.disk != "" && text == br {
		// A zip file on disk: hash it, then read its directory in place.
		if _, err := io.Copy(io.Discard, br); err != nil {
			raw.Close()
			return nil, err
		}
		file, ok := raw.(*os.File)
		if !ok {
			raw.Close()
			return nil, errors.New("archive is not a file")
		}
		info, err := file.Stat()
		if err == nil {
			o.archive, err = zip.NewReader(file, info.Size())
		}
		if err != nil {
			raw.Close()
			return nil, fmt.Errorf("reading zip archive: %w", err)
		}
		registerMethods(o.archive)
		o.close = func() { raw.Close() }
		return o, nil
	}
	// A zip inside a stream needs random access: spool it.
	spool, err := os.CreateTemp("", "argus-archive-*")
	if err != nil {
		closeText()
		raw.Close()
		return nil, err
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
			return nil, errExpanded
		}
		return nil, err
	}
	if o.archive, err = zip.NewReader(spool, n); err != nil {
		cleanup()
		return nil, fmt.Errorf("reading zip archive: %w", err)
	}
	registerMethods(o.archive)
	o.close = cleanup
	return o, ctx.Err()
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

// members lists the regular files of an archive in archive order, as units
// below parent.
func members(parent unit, z *zip.Reader) ([]unit, error) {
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
		list, err := members(u, o.archive)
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
