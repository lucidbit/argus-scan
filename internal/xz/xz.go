// Package xz decompresses .xz files: the container with its integrity
// checks and index, and the LZMA2 filter that xz uses by default. Other
// filters, such as BCJ for executables, are refused.
package xz

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"hash/crc64"
	"io"
)

// MaxDictionary bounds the LZMA2 dictionary, the memory a stream needs.
// The xz presets use at most 64 MiB.
const MaxDictionary = 128 << 20

var (
	magic        = []byte{0xFD, '7', 'z', 'X', 'Z', 0}
	footerMagic  = []byte{'Y', 'Z'}
	crc64Table   = crc64.MakeTable(crc64.ECMA)
	errFormat    = errors.New("xz: invalid stream")
	errChecksum  = errors.New("xz: checksum mismatch")
	errTruncated = errors.New("xz: unexpected end of data")
)

const (
	checkNone   = 0x00
	checkCRC32  = 0x01
	checkCRC64  = 0x04
	checkSHA256 = 0x0A
)

type record struct{ unpadded, uncompressed int64 }

// Reader decompresses the concatenated xz streams of an input.
type Reader struct {
	in  *bufio.Reader
	err error

	check     byte
	flags     [2]byte
	records   []record
	streamOff int64 // bytes read from the input

	// The block being decoded.
	inBlock          bool
	hash             hash.Hash
	headerSize       int64
	compressedStart  int64
	declaredPacked   int64
	declaredUnpacked int64
	unpacked         int64

	// LZMA2 state.
	dict     window
	lz       lzma
	needDict bool
	needProp bool
	chunk    int // output left in the chunk
	raw      bool
	rc       rangeDecoder
	packed   []byte
}

// NewReader reads the first stream header.
func NewReader(r io.Reader) (*Reader, error) {
	z := &Reader{in: bufio.NewReaderSize(r, 64<<10)}
	if err := z.streamHeader(); err != nil {
		return nil, err
	}
	return z, nil
}

func (z *Reader) full(b []byte) error {
	n, err := io.ReadFull(z.in, b)
	z.streamOff += int64(n)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return errTruncated
	}
	return err
}

func (z *Reader) streamHeader() error {
	var h [12]byte
	if err := z.full(h[:]); err != nil {
		return err
	}
	if !bytes.Equal(h[:6], magic) {
		return errFormat
	}
	if binary.LittleEndian.Uint32(h[8:]) != crc32.ChecksumIEEE(h[6:8]) {
		return errChecksum
	}
	if h[6] != 0 || h[7] > 0x0F {
		return errors.New("xz: unsupported stream flags")
	}
	switch h[7] {
	case checkNone, checkCRC32, checkCRC64, checkSHA256:
	default:
		return fmt.Errorf("xz: unsupported check type %d", h[7])
	}
	z.check, z.flags, z.records = h[7], [2]byte{h[6], h[7]}, nil
	return nil
}

func (z *Reader) checkSize() int64 {
	return map[byte]int64{checkNone: 0, checkCRC32: 4, checkCRC64: 8, checkSHA256: 32}[z.check]
}

func (z *Reader) newHash() hash.Hash {
	switch z.check {
	case checkCRC32:
		return crc32.NewIEEE()
	case checkCRC64:
		return crc64.New(crc64Table)
	case checkSHA256:
		return sha256.New()
	}
	return nil
}

// varint reads an xz multibyte integer from b.
func varint(b []byte) (uint64, int, error) {
	var v uint64
	for i := 0; i < len(b) && i < 9; i++ {
		v |= uint64(b[i]&0x7F) << (7 * i)
		if b[i]&0x80 == 0 {
			if i > 0 && b[i] == 0 {
				return 0, 0, errFormat
			}
			return v, i + 1, nil
		}
	}
	return 0, 0, errFormat
}

// blockHeader reads a block header whose first byte is size, or reports
// the index when size is zero.
func (z *Reader) blockHeader(size byte) error {
	n := (int(size) + 1) * 4
	h := make([]byte, n)
	h[0] = size
	if err := z.full(h[1:]); err != nil {
		return err
	}
	if binary.LittleEndian.Uint32(h[n-4:]) != crc32.ChecksumIEEE(h[:n-4]) {
		return errChecksum
	}
	flags := h[1]
	if flags&0x3C != 0 {
		return errors.New("xz: unsupported block flags")
	}
	body := h[2 : n-4]
	z.declaredPacked, z.declaredUnpacked = -1, -1
	for _, present := range []struct {
		bit  byte
		dest *int64
	}{{0x40, &z.declaredPacked}, {0x80, &z.declaredUnpacked}} {
		if flags&present.bit != 0 {
			v, k, err := varint(body)
			if err != nil || v > 1<<62 {
				return errFormat
			}
			*present.dest, body = int64(v), body[k:]
		}
	}
	if z.declaredPacked == 0 {
		return errFormat
	}
	if filters := int(flags&0x03) + 1; filters != 1 {
		return errors.New("xz: only the LZMA2 filter is supported. Decompress the file with xz -d first")
	}
	id, k, err := varint(body)
	if err != nil {
		return err
	}
	body = body[k:]
	propSize, k, err := varint(body)
	if err != nil {
		return err
	}
	body = body[k:]
	if id != 0x21 {
		return fmt.Errorf("xz: unsupported filter 0x%x. Only LZMA2 is supported", id)
	}
	if propSize != 1 || len(body) < 1 {
		return errFormat
	}
	dict := body[0]
	if dict > 40 {
		return errFormat
	}
	size64 := uint64(0xFFFFFFFF)
	if dict < 40 {
		size64 = uint64(2|dict&1) << (dict/2 + 11)
	}
	if size64 > MaxDictionary {
		return fmt.Errorf("xz: the %d MiB dictionary exceeds the %d MiB limit", size64>>20, MaxDictionary>>20)
	}
	for _, b := range body[1:] {
		if b != 0 {
			return errFormat
		}
	}
	z.dict.reset(int(size64))
	z.dict.buf = z.dict.buf[:min(len(z.dict.buf), int(size64))]
	z.inBlock, z.headerSize, z.compressedStart, z.unpacked = true, int64(n), z.streamOff, 0
	z.needDict, z.needProp, z.chunk, z.raw = true, true, 0, false
	z.hash = z.newHash()
	return nil
}

// endBlock reads the block padding and check after the LZMA2 end marker.
func (z *Reader) endBlock() error {
	packed := z.streamOff - z.compressedStart
	if z.declaredPacked >= 0 && packed != z.declaredPacked || z.declaredUnpacked >= 0 && z.unpacked != z.declaredUnpacked {
		return errors.New("xz: block size does not match its header")
	}
	if pad := (4 - packed%4) % 4; pad > 0 {
		b := make([]byte, pad)
		if err := z.full(b); err != nil {
			return err
		}
		if !bytes.Equal(b, make([]byte, pad)) {
			return errFormat
		}
	}
	if z.hash != nil {
		want := make([]byte, z.checkSize())
		if err := z.full(want); err != nil {
			return err
		}
		got := z.hash.Sum(nil)
		if z.check != checkSHA256 {
			// CRC32 and CRC64 are stored little-endian.
			slicesReverse(got)
		}
		if !bytes.Equal(got, want) {
			return errChecksum
		}
	}
	z.records = append(z.records, record{z.headerSize + packed + z.checkSize(), z.unpacked})
	z.inBlock = false
	return nil
}

func slicesReverse(b []byte) {
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
}

// index reads the index and footer of a stream and checks them against
// the blocks decoded.
func (z *Reader) index() error {
	start := z.streamOff - 1
	crc := crc32.NewIEEE()
	crc.Write([]byte{0})
	readVarint := func() (int64, error) {
		var b [9]byte
		for i := 0; i < 9; i++ {
			c, err := z.in.ReadByte()
			if err != nil {
				return 0, errTruncated
			}
			z.streamOff++
			crc.Write([]byte{c})
			b[i] = c
			if c&0x80 == 0 {
				v, _, err := varint(b[:i+1])
				return int64(v), err
			}
		}
		return 0, errFormat
	}
	count, err := readVarint()
	if err != nil {
		return err
	}
	if count != int64(len(z.records)) {
		return errors.New("xz: the index does not match the blocks")
	}
	for _, r := range z.records {
		unpadded, err := readVarint()
		if err != nil {
			return err
		}
		uncompressed, err := readVarint()
		if err != nil {
			return err
		}
		if unpadded != r.unpadded || uncompressed != r.uncompressed {
			return errors.New("xz: the index does not match the blocks")
		}
	}
	size := z.streamOff - start
	if pad := (4 - size%4) % 4; pad > 0 {
		b := make([]byte, pad)
		if err := z.full(b); err != nil {
			return err
		}
		if !bytes.Equal(b, make([]byte, pad)) {
			return errFormat
		}
		crc.Write(b)
		size += pad
	}
	var sum [4]byte
	if err := z.full(sum[:]); err != nil {
		return err
	}
	if binary.LittleEndian.Uint32(sum[:]) != crc.Sum32() {
		return errChecksum
	}
	size += 4
	var f [12]byte
	if err := z.full(f[:]); err != nil {
		return err
	}
	if !bytes.Equal(f[10:], footerMagic) || binary.LittleEndian.Uint32(f[:4]) != crc32.ChecksumIEEE(f[4:10]) {
		return errFormat
	}
	if int64(binary.LittleEndian.Uint32(f[4:8])+1)*4 != size || f[8] != z.flags[0] || f[9] != z.flags[1] {
		return errFormat
	}
	return nil
}

// nextStream skips stream padding and reads the next stream header, or
// returns io.EOF at the end of the input.
func (z *Reader) nextStream() error {
	padding := 0
	for {
		b, err := z.in.Peek(1)
		if len(b) == 0 {
			if err != nil && !errors.Is(err, io.EOF) {
				return err
			}
			if padding%4 != 0 {
				return errFormat
			}
			return io.EOF
		}
		if b[0] != 0 {
			break
		}
		z.in.ReadByte()
		z.streamOff++
		padding++
	}
	if padding%4 != 0 {
		return errFormat
	}
	return z.streamHeader()
}

// control reads the next LZMA2 chunk header. It returns false at the end
// of the block's LZMA2 data.
func (z *Reader) control() (bool, error) {
	c, err := z.in.ReadByte()
	if err != nil {
		return false, errTruncated
	}
	z.streamOff++
	if c == 0 {
		return false, nil
	}
	if c >= 0xE0 || c == 0x01 {
		// After a dictionary reset, the next LZMA chunk sets new
		// properties.
		z.needProp, z.needDict = true, false
		z.dict.reset(z.dict.size)
	} else if z.needDict {
		return false, errCorrupt
	}
	var h [4]byte
	if c < 0x80 {
		if c > 0x02 {
			return false, errCorrupt
		}
		if err := z.full(h[:2]); err != nil {
			return false, err
		}
		z.chunk, z.raw = int(binary.BigEndian.Uint16(h[:2]))+1, true
		return true, nil
	}
	if err := z.full(h[:4]); err != nil {
		return false, err
	}
	z.chunk = int(c&0x1F)<<16 + int(binary.BigEndian.Uint16(h[:2])) + 1
	packed := int(binary.BigEndian.Uint16(h[2:])) + 1
	switch reset := (c >> 5) & 0x03; {
	case reset >= 2:
		p, err := z.in.ReadByte()
		if err != nil {
			return false, errTruncated
		}
		z.streamOff++
		if err := z.lz.setProps(p); err != nil {
			return false, err
		}
		z.needProp = false
		fallthrough
	case reset == 1:
		if z.needProp {
			return false, errCorrupt
		}
		z.lz.resetState()
	default:
		if z.needProp {
			return false, errCorrupt
		}
	}
	if cap(z.packed) < packed {
		z.packed = make([]byte, packed)
	}
	z.packed = z.packed[:packed]
	if err := z.full(z.packed); err != nil {
		return false, err
	}
	z.raw = false
	return true, z.rc.init(z.packed)
}

// Read decompresses into p.
func (z *Reader) Read(p []byte) (int, error) {
	if z.err != nil {
		return 0, z.err
	}
	n, err := z.read(p)
	if n > 0 && z.hash != nil {
		z.hash.Write(p[:n])
	}
	z.unpacked += int64(n)
	if err != nil {
		z.err = err
	}
	return n, err
}

func (z *Reader) read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if z.dict.start < z.dict.pos {
			return z.dict.read(p), nil
		}
		if !z.inBlock {
			size, err := z.in.ReadByte()
			if err != nil {
				return 0, errTruncated
			}
			z.streamOff++
			if size != 0 {
				if err := z.blockHeader(size); err != nil {
					return 0, err
				}
				continue
			}
			if err := z.index(); err != nil {
				return 0, err
			}
			if err := z.nextStream(); err != nil {
				return 0, err
			}
			continue
		}
		if z.chunk == 0 {
			more, err := z.control()
			if err != nil {
				return 0, err
			}
			if !more {
				if err := z.endBlock(); err != nil {
					return 0, err
				}
			}
			continue
		}
		z.dict.setLimit(len(p))
		if z.raw {
			n := min(z.chunk, z.dict.limit-z.dict.pos)
			b := z.dict.buf[z.dict.pos : z.dict.pos+n]
			if err := z.full(b); err != nil {
				return 0, err
			}
			z.dict.pos += n
			z.dict.total += int64(n)
			z.chunk -= n
			continue
		}
		n, err := z.lz.decode(&z.rc, &z.dict, z.chunk)
		z.chunk -= n
		if err != nil {
			return 0, err
		}
		if z.chunk == 0 && (z.lz.pendingLen > 0 || !z.rc.finished()) {
			return 0, errCorrupt
		}
	}
}
