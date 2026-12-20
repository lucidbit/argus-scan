// Package zstd decompresses Zstandard frames as RFC 8878 defines them,
// including skippable frames and content checksums. Frames that need a
// dictionary are refused.
package zstd

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// MaxWindow bounds the history a frame may reference. Decoding keeps up to
// twice the window. zstd uses at most 8 MiB below level 20, and 128 MiB
// with --ultra or --long.
const MaxWindow = 128 << 20

// trimStep is the least output decoded between trims of the history.
const trimStep = 1 << 20

const (
	frameMagic     = 0xFD2FB528
	skippableMagic = 0x184D2A50
)

var errTruncated = errors.New("zstd: unexpected end of data")

// Reader decompresses the concatenated frames of an input.
type Reader struct {
	in  *bufio.Reader
	err error

	// hist holds at least the window of decoded history, then the output
	// not yet read.
	hist []byte
	read int

	inFrame  bool
	last     bool
	window   int
	checksum bool
	hash     xxh64
	content  int64
	produced int64

	// The block being decoded starts at blockStart and may hold up to
	// blockLimit bytes.
	blockStart, blockLimit int

	huff       *huffTable
	ll, of, ml *fseTable
	reps       [3]uint32
	block      []byte
	lit        []byte
}

// NewReader checks that the input starts with a frame.
func NewReader(r io.Reader) (*Reader, error) {
	z := &Reader{in: bufio.NewReaderSize(r, 64<<10), lit: make([]byte, maxBlock)}
	head, err := z.in.Peek(4)
	if err != nil {
		return nil, errTruncated
	}
	if m := binary.LittleEndian.Uint32(head); m != frameMagic && m&0xFFFFFFF0 != skippableMagic {
		return nil, errors.New("zstd: not a Zstandard frame")
	}
	return z, nil
}

func (z *Reader) full(b []byte) error {
	if _, err := io.ReadFull(z.in, b); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return errTruncated
		}
		return err
	}
	return nil
}

// frameHeader starts the next frame. It returns io.EOF at the end of the
// input.
func (z *Reader) frameHeader() error {
	for {
		var m [4]byte
		if n, err := io.ReadFull(z.in, m[:]); n == 0 && errors.Is(err, io.EOF) {
			return io.EOF
		} else if err != nil {
			return errTruncated
		}
		magic := binary.LittleEndian.Uint32(m[:])
		if magic&0xFFFFFFF0 == skippableMagic {
			if err := z.full(m[:]); err != nil {
				return err
			}
			if _, err := io.CopyN(io.Discard, z.in, int64(binary.LittleEndian.Uint32(m[:]))); err != nil {
				return errTruncated
			}
			continue
		}
		if magic != frameMagic {
			return errors.New("zstd: invalid frame")
		}
		break
	}
	fhd, err := z.in.ReadByte()
	if err != nil {
		return errTruncated
	}
	if fhd&0x08 != 0 {
		return errors.New("zstd: reserved frame header bit set")
	}
	single := fhd&0x20 != 0
	z.checksum = fhd&0x04 != 0
	window := uint64(0)
	if !single {
		wd, err := z.in.ReadByte()
		if err != nil {
			return errTruncated
		}
		base := uint64(1) << (10 + wd>>3)
		window = base + base/8*uint64(wd&7)
	}
	var field [8]byte
	if n := [4]int{0, 1, 2, 4}[fhd&3]; n > 0 {
		if err := z.full(field[:n]); err != nil {
			return err
		}
		if binary.LittleEndian.Uint32(append(field[:n:n], make([]byte, 4-n)...)) != 0 {
			return errors.New("zstd: frames that need a dictionary are not supported")
		}
	}
	z.content = -1
	sizes := [4]int{0, 2, 4, 8}
	if n := sizes[fhd>>6]; n > 0 || single {
		if n == 0 {
			n = 1
		}
		field = [8]byte{}
		if err := z.full(field[:n]); err != nil {
			return err
		}
		v := binary.LittleEndian.Uint64(field[:])
		if n == 2 {
			v += 256
		}
		if v > 1<<62 {
			return errCorrupt
		}
		z.content = int64(v)
	}
	if single {
		window = uint64(z.content)
	}
	if window > MaxWindow {
		return fmt.Errorf("zstd: the %d MiB window exceeds the %d MiB limit", window>>20, MaxWindow>>20)
	}
	z.window = int(window)
	z.inFrame, z.last, z.produced = true, false, 0
	// The history holds the window and up to as much again before it is
	// trimmed, plus one block. Reserve it at once, so growing it never
	// copies or leaves old arrays for the collector.
	need := z.window + max(z.window, trimStep) + maxBlock
	if z.content >= 0 {
		need = int(min(int64(need), z.content+maxBlock))
	}
	if cap(z.hist) < need {
		z.hist = make([]byte, 0, need)
	}
	z.hist, z.read = z.hist[:0], 0
	z.huff, z.ll, z.of, z.ml = nil, nil, nil, nil
	z.reps = [3]uint32{1, 4, 8}
	z.hash.reset()
	return nil
}

func (z *Reader) endFrame() error {
	if z.content >= 0 && z.produced != z.content {
		return errors.New("zstd: frame size does not match its header")
	}
	if z.checksum {
		var sum [4]byte
		if err := z.full(sum[:]); err != nil {
			return err
		}
		if binary.LittleEndian.Uint32(sum[:]) != uint32(z.hash.sum()) {
			return errors.New("zstd: checksum mismatch")
		}
	}
	z.inFrame = false
	return nil
}

// Read decompresses into p.
func (z *Reader) Read(p []byte) (int, error) {
	if z.err != nil {
		return 0, z.err
	}
	for {
		if z.read < len(z.hist) {
			n := copy(p, z.hist[z.read:])
			z.read += n
			return n, nil
		}
		var err error
		switch {
		case !z.inFrame:
			err = z.frameHeader()
		case z.last:
			err = z.endFrame()
		default:
			err = z.nextBlock()
		}
		if err != nil {
			z.err = err
			return 0, err
		}
	}
}

// nextBlock decodes one block onto the history.
func (z *Reader) nextBlock() error {
	// Keep the window of history and drop what is older, in amortized
	// steps.
	if excess := len(z.hist) - z.window; excess >= max(z.window, trimStep) {
		n := copy(z.hist, z.hist[excess:])
		z.hist, z.read = z.hist[:n], n
	}
	var h [3]byte
	if err := z.full(h[:]); err != nil {
		return err
	}
	header := uint32(h[0]) | uint32(h[1])<<8 | uint32(h[2])<<16
	z.last = header&1 != 0
	size := int(header >> 3)
	limit := min(z.window, maxBlock)
	start := len(z.hist)
	z.blockStart, z.blockLimit = start, limit
	switch header >> 1 & 3 {
	case 0:
		if size > limit {
			return errCorrupt
		}
		z.hist = append(z.hist, make([]byte, size)...)
		if err := z.full(z.hist[start:]); err != nil {
			return err
		}
	case 1:
		if size > limit {
			return errCorrupt
		}
		b, err := z.in.ReadByte()
		if err != nil {
			return errTruncated
		}
		for i := 0; i < size; i++ {
			z.hist = append(z.hist, b)
		}
	case 2:
		if size > limit {
			return errCorrupt
		}
		if cap(z.block) < size {
			z.block = make([]byte, size)
		}
		z.block = z.block[:size]
		if err := z.full(z.block); err != nil {
			return err
		}
		if err := z.compressed(z.block); err != nil {
			return err
		}
		if len(z.hist)-start > limit {
			return errCorrupt
		}
	default:
		return errCorrupt
	}
	out := z.hist[start:]
	z.produced += int64(len(out))
	if z.checksum {
		z.hash.Write(out)
	}
	if z.content >= 0 && z.produced > z.content {
		return errors.New("zstd: frame size does not match its header")
	}
	return nil
}

// compressed decodes a block's literals and sequences onto the history.
func (z *Reader) compressed(in []byte) error {
	lit, n, err := z.literals(in)
	if err != nil {
		return err
	}
	in = in[n:]
	if len(in) == 0 {
		return errCorrupt
	}
	count := int(in[0])
	switch {
	case count == 0:
		if len(in) != 1 || len(lit) > z.blockLimit {
			return errCorrupt
		}
		z.hist = append(z.hist, lit...)
		return nil
	case count < 128:
		in = in[1:]
	case count < 255:
		if len(in) < 2 {
			return errCorrupt
		}
		count, in = (count-128)<<8+int(in[1]), in[2:]
	default:
		if len(in) < 3 {
			return errCorrupt
		}
		count, in = int(in[1])+int(in[2])<<8+0x7F00, in[3:]
	}
	if len(in) == 0 {
		return errCorrupt
	}
	modes := in[0]
	if modes&3 != 0 {
		return errCorrupt
	}
	in = in[1:]
	tables := []struct {
		dest      **fseTable
		mode      byte
		def       *fseTable
		maxLog    uint
		maxSymbol int
	}{
		{&z.ll, modes >> 6, defaultLiteralLengths, 9, 35},
		{&z.of, modes >> 4 & 3, defaultOffsets, 8, 31},
		{&z.ml, modes >> 2 & 3, defaultMatchLengths, 9, 52},
	}
	for _, t := range tables {
		switch t.mode {
		case 0:
			*t.dest = t.def
		case 1:
			if len(in) == 0 || int(in[0]) > t.maxSymbol {
				return errCorrupt
			}
			*t.dest, in = rleTable(in[0]), in[1:]
		case 2:
			table, k, err := readFSE(in, t.maxLog, t.maxSymbol)
			if err != nil || k > len(in) {
				return errCorrupt
			}
			*t.dest, in = table, in[k:]
		case 3:
			if *t.dest == nil {
				return errCorrupt
			}
		}
	}
	return z.execute(in, lit, count)
}

// execute decodes count sequences from in and runs them: each copies
// literals and then a match from the history.
func (z *Reader) execute(in, lit []byte, count int) error {
	var br backward
	if err := br.init(in); err != nil {
		return err
	}
	ll, of, ml := z.ll, z.of, z.ml
	llState, ofState, mlState := br.read(ll.log), br.read(of.log), br.read(ml.log)
	for i := 0; i < count; i++ {
		llE, ofE, mlE := ll.entries[llState], of.entries[ofState], ml.entries[mlState]
		if ofE.symbol > 31 || mlE.symbol > 52 || llE.symbol > 35 {
			return errCorrupt
		}
		offsetValue := uint32(1)<<ofE.symbol + uint32(br.read(uint(ofE.symbol)))
		matchLength := int(matchBase[mlE.symbol] + uint32(br.read(uint(matchBits[mlE.symbol]))))
		literalLength := int(literalBase[llE.symbol] + uint32(br.read(uint(literalBits[llE.symbol]))))
		var offset uint32
		if offsetValue > 3 {
			offset = offsetValue - 3
			z.reps = [3]uint32{offset, z.reps[0], z.reps[1]}
		} else {
			// With no literals, repeat offsets shift by one, and the third
			// is the first minus one.
			index := int(offsetValue) - 1
			if literalLength == 0 {
				index++
			}
			switch index {
			case 0:
				offset = z.reps[0]
			case 1:
				offset = z.reps[1]
				z.reps = [3]uint32{offset, z.reps[0], z.reps[2]}
			case 2:
				offset = z.reps[2]
				z.reps = [3]uint32{offset, z.reps[0], z.reps[1]}
			default:
				offset = z.reps[0] - 1
				z.reps = [3]uint32{offset, z.reps[0], z.reps[1]}
			}
		}
		if literalLength > len(lit) || len(z.hist)-z.blockStart+literalLength+matchLength > z.blockLimit {
			return errCorrupt
		}
		z.hist = append(z.hist, lit[:literalLength]...)
		lit = lit[literalLength:]
		if offset == 0 || int(offset) > len(z.hist) || int(offset) > z.window {
			return errCorrupt
		}
		from := len(z.hist) - int(offset)
		for matchLength > 0 {
			n := min(matchLength, int(offset))
			z.hist = append(z.hist, z.hist[from:from+n]...)
			from += n
			matchLength -= n
		}
		if i < count-1 {
			llState = uint64(llE.base) + br.read(uint(llE.bits))
			mlState = uint64(mlE.base) + br.read(uint(mlE.bits))
			ofState = uint64(ofE.base) + br.read(uint(ofE.bits))
		}
		if br.overflowed() {
			return errCorrupt
		}
	}
	if !br.finished() || len(z.hist)-z.blockStart+len(lit) > z.blockLimit {
		return errCorrupt
	}
	z.hist = append(z.hist, lit...)
	return nil
}
