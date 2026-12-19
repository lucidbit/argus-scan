package zstd

import (
	"encoding/binary"
	"math/bits"
)

// backward reads a bit stream from its end, as Huffman and FSE streams are
// written. The final byte holds a 1 bit that marks where the stream starts.
type backward struct {
	in       []byte
	off      int    // start of the loaded word in in
	value    uint64 // the word in[off:off+8], or the whole of a short stream
	consumed uint   // bits used from the top of value
	limit    uint   // bits of value that hold stream data
}

func (b *backward) init(in []byte) error {
	if len(in) == 0 || in[len(in)-1] == 0 {
		return errCorrupt
	}
	b.in = in
	if len(in) >= 8 {
		b.off = len(in) - 8
		b.value = binary.LittleEndian.Uint64(in[b.off:])
		b.limit = 64
	} else {
		b.off = 0
		var w [8]byte
		copy(w[8-len(in):], in)
		b.value = binary.LittleEndian.Uint64(w[:])
		b.limit = uint(len(in)) * 8
	}
	b.consumed = uint(9 - bits.Len8(in[len(in)-1]))
	return nil
}

func (b *backward) reload() {
	if b.consumed < 8 || len(b.in) < 8 {
		return
	}
	step := int(b.consumed >> 3)
	if step > b.off {
		step = b.off
	}
	if step == 0 {
		return
	}
	b.off -= step
	b.consumed -= uint(step) * 8
	b.value = binary.LittleEndian.Uint64(b.in[b.off:])
}

// peek returns the next n bits, padding with zeros past the start.
func (b *backward) peek(n uint) uint64 {
	if n == 0 {
		return 0
	}
	if b.consumed+n > 64 {
		b.reload()
	}
	if b.consumed >= 64 {
		return 0
	}
	return b.value << b.consumed >> (64 - n)
}

func (b *backward) skip(n uint) { b.consumed += n }

// read returns the next n bits, up to 56.
func (b *backward) read(n uint) uint64 {
	v := b.peek(n)
	b.consumed += n
	return v
}

// overflowed tells whether more bits were read than the stream holds.
func (b *backward) overflowed() bool {
	return b.off == 0 && b.consumed > b.limit
}

// finished tells whether every bit of the stream was read, and no more.
func (b *backward) finished() bool {
	return b.off == 0 && b.consumed == b.limit
}

// forward reads little-endian bit fields from the start of a slice, as FSE
// table descriptions are written. Bits past the end read as zero, and over
// tells whether the bits used run past it.
type forward struct {
	in  []byte
	bit int
}

func (f *forward) read(n int) uint32 {
	var v uint32
	for i := 0; i < n; i++ {
		if byteIndex := (f.bit + i) >> 3; byteIndex < len(f.in) {
			v |= uint32(f.in[byteIndex]>>((f.bit+i)&7)&1) << i
		}
	}
	f.bit += n
	return v
}

func (f *forward) over() bool { return f.bit > len(f.in)*8 }

// xxh64 is XXH64 with seed 0, whose low 32 bits form a frame checksum.
type xxh64 struct {
	v   [4]uint64
	buf [32]byte
	n   int
	len uint64
}

const (
	prime1 uint64 = 11400714785074694791
	prime2 uint64 = 14029467366897019727
	prime3 uint64 = 1609587929392839161
	prime4 uint64 = 9650029242287828579
	prime5 uint64 = 2870177450012600261
)

func (h *xxh64) reset() {
	// The sums wrap, so they are computed at run time.
	p1, p2 := prime1, prime2
	*h = xxh64{v: [4]uint64{p1 + p2, p2, 0, 0 - p1}}
}

func round(acc, input uint64) uint64 {
	acc += input * prime2
	acc = bits.RotateLeft64(acc, 31)
	return acc * prime1
}

func (h *xxh64) Write(p []byte) {
	h.len += uint64(len(p))
	if h.n > 0 {
		k := copy(h.buf[h.n:], p)
		h.n += k
		p = p[k:]
		if h.n < 32 {
			return
		}
		h.block(h.buf[:])
		h.n = 0
	}
	for len(p) >= 32 {
		h.block(p[:32])
		p = p[32:]
	}
	h.n = copy(h.buf[:], p)
}

func (h *xxh64) block(b []byte) {
	for i := range h.v {
		h.v[i] = round(h.v[i], binary.LittleEndian.Uint64(b[8*i:]))
	}
}

func merge(acc, v uint64) uint64 {
	acc ^= round(0, v)
	return acc*prime1 + prime4
}

func (h *xxh64) sum() uint64 {
	var acc uint64
	if h.len >= 32 {
		acc = bits.RotateLeft64(h.v[0], 1) + bits.RotateLeft64(h.v[1], 7) + bits.RotateLeft64(h.v[2], 12) + bits.RotateLeft64(h.v[3], 18)
		for _, v := range h.v {
			acc = merge(acc, v)
		}
	} else {
		acc = h.v[2] + prime5
	}
	acc += h.len
	p := h.buf[:h.n]
	for ; len(p) >= 8; p = p[8:] {
		acc ^= round(0, binary.LittleEndian.Uint64(p))
		acc = bits.RotateLeft64(acc, 27)*prime1 + prime4
	}
	if len(p) >= 4 {
		acc ^= uint64(binary.LittleEndian.Uint32(p)) * prime1
		acc = bits.RotateLeft64(acc, 23)*prime2 + prime3
		p = p[4:]
	}
	for _, c := range p {
		acc ^= uint64(c) * prime5
		acc = bits.RotateLeft64(acc, 11) * prime1
	}
	acc ^= acc >> 33
	acc *= prime2
	acc ^= acc >> 29
	acc *= prime3
	acc ^= acc >> 32
	return acc
}
