package zstd

import "encoding/binary"

// maxBlock is the largest a block's content can be.
const maxBlock = 128 << 10

type huffEntry struct{ symbol, bits uint8 }

type huffTable struct {
	maxBits uint
	entries []huffEntry
}

// readHuffman reads a Huffman tree description and returns the table and
// the number of bytes it used.
func readHuffman(in []byte) (*huffTable, int, error) {
	if len(in) == 0 {
		return nil, 0, errCorrupt
	}
	var weights [256]uint8
	n, used := 0, 1
	if header := int(in[0]); header < 128 {
		if len(in) < 1+header {
			return nil, 0, errCorrupt
		}
		data := in[1 : 1+header]
		table, k, err := readFSE(data, 6, 255)
		if err != nil || k >= len(data) {
			return nil, 0, errCorrupt
		}
		var br backward
		if err := br.init(data[k:]); err != nil {
			return nil, 0, err
		}
		// Two states take turns until the stream runs out, then the
		// other state's symbol is the last.
		s1, s2 := uint32(br.read(table.log)), uint32(br.read(table.log))
		for {
			if n >= 255 {
				return nil, 0, errCorrupt
			}
			e := table.entries[s1]
			weights[n] = e.symbol
			n++
			s1 = uint32(e.base) + uint32(br.read(uint(e.bits)))
			if br.overflowed() {
				weights[n] = table.entries[s2].symbol
				n++
				break
			}
			if n >= 255 {
				return nil, 0, errCorrupt
			}
			e = table.entries[s2]
			weights[n] = e.symbol
			n++
			s2 = uint32(e.base) + uint32(br.read(uint(e.bits)))
			if br.overflowed() {
				weights[n] = table.entries[s1].symbol
				n++
				break
			}
		}
		used += header
	} else {
		n = header - 127
		size := (n + 1) / 2
		if len(in) < 1+size {
			return nil, 0, errCorrupt
		}
		for i := 0; i < n; i++ {
			b := in[1+i/2]
			if i%2 == 0 {
				weights[i] = b >> 4
			} else {
				weights[i] = b & 15
			}
		}
		used += size
	}
	t, err := buildHuffman(weights[:n])
	return t, used, err
}

// buildHuffman completes the weights with the implied last one and builds
// the canonical decoding table.
func buildHuffman(weights []uint8) (*huffTable, error) {
	var total uint32
	for _, w := range weights {
		if w > 12 {
			return nil, errCorrupt
		}
		if w > 0 {
			total += 1 << (w - 1)
		}
	}
	if total == 0 {
		return nil, errCorrupt
	}
	maxBits := highBit(total) + 1
	if maxBits > 12 {
		return nil, errCorrupt
	}
	left := uint32(1)<<maxBits - total
	if left&(left-1) != 0 {
		return nil, errCorrupt
	}
	weights = append(weights[:len(weights):len(weights)], uint8(highBit(left)+1))
	var rankCount [13]uint32
	nb := make([]uint8, len(weights))
	for s, w := range weights {
		if w > 0 {
			nb[s] = uint8(maxBits + 1 - int(w))
			rankCount[nb[s]]++
		}
	}
	// Codes of one bit length come in pairs, so their count is even.
	if c := rankCount[maxBits]; c < 2 || c&1 != 0 {
		return nil, errCorrupt
	}
	t := &huffTable{maxBits: uint(maxBits), entries: make([]huffEntry, 1<<maxBits)}
	var rankIndex [14]uint32
	for i := maxBits; i >= 1; i-- {
		rankIndex[i-1] = rankIndex[i] + rankCount[i]<<(maxBits-i)
		for j := rankIndex[i]; j < rankIndex[i-1]; j++ {
			t.entries[j].bits = uint8(i)
		}
	}
	for s, b := range nb {
		if b == 0 {
			continue
		}
		code := rankIndex[b]
		length := uint32(1) << (maxBits - int(b))
		for j := code; j < code+length; j++ {
			t.entries[j].symbol = uint8(s)
		}
		rankIndex[b] += length
	}
	return t, nil
}

// decode fills out from one stream, which it must consume exactly.
func (t *huffTable) decode(out, in []byte) error {
	var br backward
	if err := br.init(in); err != nil {
		return err
	}
	for i := range out {
		e := t.entries[br.peek(t.maxBits)]
		out[i] = e.symbol
		br.skip(uint(e.bits))
	}
	if !br.finished() {
		return errCorrupt
	}
	return nil
}

// literals reads a literals section into d.lit and returns the literals and
// the number of bytes the section used.
func (d *Reader) literals(in []byte) ([]byte, int, error) {
	if len(in) == 0 {
		return nil, 0, errCorrupt
	}
	kind, format := in[0]&3, in[0]>>2&3
	if kind < 2 {
		var size, header int
		switch format {
		case 0, 2:
			size, header = int(in[0]>>3), 1
		case 1:
			if len(in) < 2 {
				return nil, 0, errCorrupt
			}
			size, header = int(in[0]>>4)+int(in[1])<<4, 2
		case 3:
			if len(in) < 3 {
				return nil, 0, errCorrupt
			}
			size, header = int(in[0]>>4)+int(in[1])<<4+int(in[2])<<12, 3
		}
		if size > maxBlock {
			return nil, 0, errCorrupt
		}
		if kind == 0 {
			if len(in) < header+size {
				return nil, 0, errCorrupt
			}
			return in[header : header+size], header + size, nil
		}
		if len(in) < header+1 {
			return nil, 0, errCorrupt
		}
		lit := d.lit[:size]
		for i := range lit {
			lit[i] = in[header]
		}
		return lit, header + 1, nil
	}
	var header, regen, packed int
	streams := 4
	switch format {
	case 0, 1:
		if len(in) < 3 {
			return nil, 0, errCorrupt
		}
		v := uint32(in[0]) | uint32(in[1])<<8 | uint32(in[2])<<16
		header, regen, packed = 3, int(v>>4&0x3FF), int(v>>14&0x3FF)
		if format == 0 {
			streams = 1
		}
	case 2:
		if len(in) < 4 {
			return nil, 0, errCorrupt
		}
		v := binary.LittleEndian.Uint32(in)
		header, regen, packed = 4, int(v>>4&0x3FFF), int(v>>18&0x3FFF)
	case 3:
		if len(in) < 5 {
			return nil, 0, errCorrupt
		}
		v := uint64(binary.LittleEndian.Uint32(in)) | uint64(in[4])<<32
		header, regen, packed = 5, int(v>>4&0x3FFFF), int(v>>22&0x3FFFF)
	}
	if regen > maxBlock || len(in) < header+packed {
		return nil, 0, errCorrupt
	}
	data := in[header : header+packed]
	if kind == 2 {
		t, k, err := readHuffman(data)
		if err != nil {
			return nil, 0, err
		}
		d.huff, data = t, data[k:]
	} else if d.huff == nil {
		return nil, 0, errCorrupt
	}
	lit := d.lit[:regen]
	if streams == 1 {
		return lit, header + packed, d.huff.decode(lit, data)
	}
	if len(data) < 6 {
		return nil, 0, errCorrupt
	}
	sizes := [4]int{int(binary.LittleEndian.Uint16(data)), int(binary.LittleEndian.Uint16(data[2:])), int(binary.LittleEndian.Uint16(data[4:]))}
	data = data[6:]
	sizes[3] = len(data) - sizes[0] - sizes[1] - sizes[2]
	segment := (regen + 3) / 4
	if sizes[3] < 0 || 3*segment > regen {
		return nil, 0, errCorrupt
	}
	for i := 0; i < 4; i++ {
		start, end := i*segment, min(regen, (i+1)*segment)
		if i == 3 {
			end = regen
		}
		if err := d.huff.decode(lit[start:end], data[:sizes[i]]); err != nil {
			return nil, 0, err
		}
		data = data[sizes[i]:]
	}
	return lit, header + packed, nil
}
