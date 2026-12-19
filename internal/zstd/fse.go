package zstd

import (
	"errors"
	"math/bits"
)

var errCorrupt = errors.New("zstd: corrupt data")

// fseEntry is one state of an FSE decoding table.
type fseEntry struct {
	symbol uint8
	bits   uint8
	base   uint16
}

type fseTable struct {
	log     uint
	entries []fseEntry
}

func highBit(v uint32) int { return bits.Len32(v) - 1 }

// readFSE reads a table description from in and returns the table and the
// number of bytes used. maxLog and maxSymbol bound it for its use.
func readFSE(in []byte, maxLog uint, maxSymbol int) (*fseTable, int, error) {
	f := forward{in: in}
	log := uint(f.read(4)) + 5
	if log > maxLog {
		return nil, 0, errCorrupt
	}
	remaining := int32(1) << log
	var counts [256]int16
	symbol := 0
	for remaining > 0 && symbol <= maxSymbol {
		n := highBit(uint32(remaining+1)) + 1
		v := f.read(n)
		lowMask := uint32(1)<<(n-1) - 1
		threshold := uint32(1)<<n - 1 - uint32(remaining+1)
		if v&lowMask < threshold {
			f.bit--
			v &= lowMask
		} else if v > lowMask {
			v -= threshold
		}
		count := int16(v) - 1
		if count < 0 {
			remaining--
		} else {
			remaining -= int32(count)
		}
		counts[symbol] = count
		symbol++
		if count == 0 {
			for {
				repeat := int(f.read(2))
				for i := 0; i < repeat && symbol <= maxSymbol; i++ {
					counts[symbol] = 0
					symbol++
				}
				if repeat != 3 {
					break
				}
			}
		}
		if f.over() {
			return nil, 0, errCorrupt
		}
	}
	if remaining != 0 || f.over() {
		return nil, 0, errCorrupt
	}
	t, err := buildFSE(counts[:symbol], log)
	return t, (f.bit + 7) / 8, err
}

// buildFSE spreads the symbols of a normalized distribution over the table.
func buildFSE(counts []int16, log uint) (*fseTable, error) {
	size := 1 << log
	t := &fseTable{log: log, entries: make([]fseEntry, size)}
	next := make([]uint32, len(counts))
	high := size
	for s, c := range counts {
		if c == -1 {
			high--
			t.entries[high].symbol = uint8(s)
			next[s] = 1
		}
	}
	step := size>>1 + size>>3 + 3
	mask := size - 1
	pos := 0
	for s, c := range counts {
		if c <= 0 {
			continue
		}
		next[s] = uint32(c)
		for i := 0; i < int(c); i++ {
			t.entries[pos].symbol = uint8(s)
			for {
				pos = (pos + step) & mask
				if pos < high {
					break
				}
			}
		}
	}
	if pos != 0 {
		return nil, errCorrupt
	}
	for i := range t.entries {
		s := t.entries[i].symbol
		state := next[s]
		next[s]++
		nb := int(log) - highBit(state)
		if nb < 0 {
			return nil, errCorrupt
		}
		t.entries[i].bits = uint8(nb)
		t.entries[i].base = uint16(state<<nb) - uint16(size)
	}
	return t, nil
}

// rleTable always decodes one symbol and reads no bits.
func rleTable(symbol uint8) *fseTable {
	return &fseTable{log: 0, entries: []fseEntry{{symbol: symbol}}}
}

func mustBuild(counts []int16, log uint) *fseTable {
	t, err := buildFSE(counts, log)
	if err != nil {
		panic(err)
	}
	return t
}

// The predefined distributions of RFC 8878.
var (
	defaultLiteralLengths = mustBuild([]int16{4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1}, 6)
	defaultMatchLengths   = mustBuild([]int16{1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1}, 6)
	defaultOffsets        = mustBuild([]int16{1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1}, 5)
)

// Baselines and extra bits of the literal and match length codes.
var (
	literalBase = [36]uint32{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536}
	literalBits = [36]uint8{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	matchBase   = [53]uint32{3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34,
		35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051, 4099, 8195, 16387, 32771, 65539}
	matchBits = [53]uint8{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
)
