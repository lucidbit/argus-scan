package xz

import "errors"

var errCorrupt = errors.New("xz: corrupt LZMA2 data")

// rangeDecoder reads the arithmetic-coded bits of one LZMA chunk from a
// byte slice that holds exactly the chunk's compressed data.
type rangeDecoder struct {
	in    []byte
	pos   int
	rng   uint32
	code  uint32
	error bool
}

func (rc *rangeDecoder) init(in []byte) error {
	if len(in) < 5 || in[0] != 0 {
		return errCorrupt
	}
	rc.in, rc.pos, rc.rng, rc.error = in, 5, 0xFFFFFFFF, false
	rc.code = uint32(in[1])<<24 | uint32(in[2])<<16 | uint32(in[3])<<8 | uint32(in[4])
	return nil
}

// normalize runs before each decoded bit, as the reference decoder does, so
// a chunk ends with its input consumed exactly.
func (rc *rangeDecoder) normalize() {
	if rc.rng < 1<<24 {
		rc.rng <<= 8
		if rc.pos < len(rc.in) {
			rc.code = rc.code<<8 | uint32(rc.in[rc.pos])
		} else {
			rc.error = true
			rc.code <<= 8
		}
		rc.pos++
	}
}

// finished tells whether the chunk ended where its encoder flushed it.
func (rc *rangeDecoder) finished() bool {
	return !rc.error && rc.pos == len(rc.in) && rc.code == 0
}

const (
	probBits  = 11
	probInit  = 1 << (probBits - 1)
	moveBits  = 5
	probLimit = 1 << probBits
)

type prob uint16

func (rc *rangeDecoder) bit(p *prob) uint32 {
	rc.normalize()
	bound := (rc.rng >> probBits) * uint32(*p)
	var b uint32
	if rc.code < bound {
		rc.rng = bound
		*p += (probLimit - *p) >> moveBits
	} else {
		rc.rng -= bound
		rc.code -= bound
		*p -= *p >> moveBits
		b = 1
	}
	return b
}

// tree decodes a bit tree of n bits, most significant first.
func (rc *rangeDecoder) tree(probs []prob, n uint) uint32 {
	m := uint32(1)
	for i := uint(0); i < n; i++ {
		m = m<<1 | rc.bit(&probs[m])
	}
	return m - 1<<n
}

// reverse decodes a bit tree of n bits, least significant first. The tree
// starts at probs[base+1], and base can be -1.
func (rc *rangeDecoder) reverse(probs []prob, base int, n uint) uint32 {
	m, sym := uint32(1), uint32(0)
	for i := uint(0); i < n; i++ {
		b := rc.bit(&probs[base+int(m)])
		m = m<<1 | b
		sym |= b << i
	}
	return sym
}

func (rc *rangeDecoder) direct(n uint) uint32 {
	var v uint32
	for ; n > 0; n-- {
		rc.normalize()
		rc.rng >>= 1
		rc.code -= rc.rng
		t := 0 - (rc.code >> 31)
		rc.code += rc.rng & t
		v = v<<1 + t + 1
	}
	return v
}

// window is the LZMA dictionary: the history that matches copy from, and
// the output not yet read. It grows on demand up to the dictionary size, so
// a small file compressed with a large dictionary needs little memory.
type window struct {
	buf   []byte
	size  int // dictionary size
	pos   int // next write position
	start int // first byte not yet read
	limit int // writes stop here until the output is read
	full  bool
	total int64
}

func (w *window) reset(size int) {
	w.size, w.pos, w.start, w.full, w.total = size, 0, 0, false, 0
	if w.buf == nil {
		w.buf = make([]byte, min(size, 1<<16))
	}
}

// setLimit allows up to n more bytes before the output must be read.
func (w *window) setLimit(n int) {
	if w.pos == len(w.buf) {
		if len(w.buf) < w.size && !w.full {
			grown := make([]byte, min(w.size, 2*len(w.buf)))
			copy(grown, w.buf)
			w.buf = grown
		} else {
			w.pos, w.start, w.full = 0, 0, true
		}
	}
	w.limit = min(len(w.buf), w.pos+n)
}

func (w *window) put(b byte) {
	w.buf[w.pos] = b
	w.pos++
	w.total++
}

// get returns the byte dist+1 positions back.
func (w *window) get(dist int) byte {
	i := w.pos - dist - 1
	if i < 0 {
		i += len(w.buf)
	}
	return w.buf[i]
}

func (w *window) has(dist int) bool {
	return dist < w.pos || w.full && dist < len(w.buf)
}

// repeat copies up to n bytes from dist+1 back and returns the number
// copied before the limit.
func (w *window) repeat(dist, n int) int {
	n = min(n, w.limit-w.pos)
	for i := 0; i < n; i++ {
		w.put(w.get(dist))
	}
	return n
}

// read returns the unread output and marks it read.
func (w *window) read(p []byte) int {
	n := copy(p, w.buf[w.start:w.pos])
	w.start += n
	return n
}

const (
	states       = 12
	posStatesMax = 1 << 4
	matchMinLen  = 2
	endPosModel  = 14
	fullDistance = 1 << (endPosModel >> 1)
	alignBits    = 4
	lenLowBits   = 3
	lenMidBits   = 3
	lenHighBits  = 8
)

type lengthDecoder struct {
	choice  prob
	choice2 prob
	low     [posStatesMax][1 << lenLowBits]prob
	mid     [posStatesMax][1 << lenMidBits]prob
	high    [1 << lenHighBits]prob
}

func (l *lengthDecoder) reset() {
	l.choice, l.choice2 = probInit, probInit
	for i := range l.low {
		for j := range l.low[i] {
			l.low[i][j], l.mid[i][j] = probInit, probInit
		}
	}
	for i := range l.high {
		l.high[i] = probInit
	}
}

func (l *lengthDecoder) decode(rc *rangeDecoder, posState uint32) int {
	if rc.bit(&l.choice) == 0 {
		return int(rc.tree(l.low[posState][:], lenLowBits)) + matchMinLen
	}
	if rc.bit(&l.choice2) == 0 {
		return int(rc.tree(l.mid[posState][:], lenMidBits)) + matchMinLen + 1<<lenLowBits
	}
	return int(rc.tree(l.high[:], lenHighBits)) + matchMinLen + 1<<lenLowBits + 1<<lenMidBits
}

// lzma holds the decoder state that survives between chunks of an LZMA2
// stream until a state reset.
type lzma struct {
	lc, lp, pb uint
	state      int
	reps       [4]int
	// A match that reached the output limit continues on the next pass.
	pendingLen  int
	isMatch     [states * posStatesMax]prob
	isRep       [states]prob
	isRepG0     [states]prob
	isRepG1     [states]prob
	isRepG2     [states]prob
	isRep0Long  [states * posStatesMax]prob
	posSlot     [4][1 << 6]prob
	posSpecial  [fullDistance - endPosModel]prob
	align       [1 << alignBits]prob
	matchLength lengthDecoder
	repLength   lengthDecoder
	literal     []prob
}

func (d *lzma) setProps(props byte) error {
	if props > (4*5+4)*9+8 {
		return errCorrupt
	}
	d.pb = uint(props / 45)
	props %= 45
	d.lp = uint(props / 9)
	d.lc = uint(props % 9)
	if d.lc+d.lp > 4 {
		return errors.New("xz: LZMA2 requires lc + lp <= 4")
	}
	if n := 0x300 << (d.lc + d.lp); len(d.literal) != n {
		d.literal = make([]prob, n)
	}
	return nil
}

func (d *lzma) resetState() {
	d.state, d.reps, d.pendingLen = 0, [4]int{}, 0
	for _, probs := range [][]prob{d.isMatch[:], d.isRep[:], d.isRepG0[:], d.isRepG1[:], d.isRepG2[:], d.isRep0Long[:], d.posSpecial[:], d.align[:], d.literal} {
		for i := range probs {
			probs[i] = probInit
		}
	}
	for i := range d.posSlot {
		for j := range d.posSlot[i] {
			d.posSlot[i][j] = probInit
		}
	}
	d.matchLength.reset()
	d.repLength.reset()
}

func (d *lzma) literalState(w *window) []prob {
	var prev uint32
	if w.has(0) {
		prev = uint32(w.get(0))
	}
	low := prev >> (8 - d.lc)
	high := (uint32(w.total) & (1<<d.lp - 1)) << d.lc
	off := 0x300 * (low + high)
	return d.literal[off : off+0x300]
}

// decode runs until the chunk's output is complete or the window's limit
// is reached. It returns the number of bytes produced.
func (d *lzma) decode(rc *rangeDecoder, w *window, remaining int) (int, error) {
	produced := 0
	if d.pendingLen > 0 {
		n := w.repeat(d.reps[0], min(d.pendingLen, remaining))
		d.pendingLen -= n
		produced += n
	}
	pbMask := uint32(1)<<d.pb - 1
	for produced < remaining && w.pos < w.limit {
		posState := uint32(w.total) & pbMask
		if rc.bit(&d.isMatch[d.state<<4+int(posState)]) == 0 {
			probs := d.literalState(w)
			var sym uint32 = 1
			if d.state >= 7 {
				if !w.has(d.reps[0]) {
					return produced, errCorrupt
				}
				match := uint32(w.get(d.reps[0]))
				offset := uint32(0x100)
				for sym < 0x100 {
					match <<= 1
					matchBit := match & offset
					b := rc.bit(&probs[offset+matchBit+sym])
					sym = sym<<1 | b
					if b != 0 {
						offset &= matchBit
					} else {
						offset &= ^matchBit
					}
				}
			} else {
				for sym < 0x100 {
					sym = sym<<1 | rc.bit(&probs[sym])
				}
			}
			w.put(byte(sym))
			produced++
			switch {
			case d.state < 4:
				d.state = 0
			case d.state < 10:
				d.state -= 3
			default:
				d.state -= 6
			}
			continue
		}
		var length int
		if rc.bit(&d.isRep[d.state]) != 0 {
			if !w.has(0) {
				return produced, errCorrupt
			}
			if rc.bit(&d.isRepG0[d.state]) == 0 {
				if rc.bit(&d.isRep0Long[d.state<<4+int(posState)]) == 0 {
					// A short rep: one byte at rep0.
					if d.state < 7 {
						d.state = 9
					} else {
						d.state = 11
					}
					w.put(w.get(d.reps[0]))
					produced++
					continue
				}
			} else {
				var dist int
				if rc.bit(&d.isRepG1[d.state]) == 0 {
					dist = d.reps[1]
				} else {
					if rc.bit(&d.isRepG2[d.state]) == 0 {
						dist = d.reps[2]
					} else {
						dist = d.reps[3]
						d.reps[3] = d.reps[2]
					}
					d.reps[2] = d.reps[1]
				}
				d.reps[1] = d.reps[0]
				d.reps[0] = dist
			}
			if d.state < 7 {
				d.state = 8
			} else {
				d.state = 11
			}
			length = d.repLength.decode(rc, posState)
		} else {
			d.reps[3], d.reps[2], d.reps[1] = d.reps[2], d.reps[1], d.reps[0]
			length = d.matchLength.decode(rc, posState)
			if d.state < 7 {
				d.state = 7
			} else {
				d.state = 10
			}
			lenState := min(length-matchMinLen, 3)
			slot := rc.tree(d.posSlot[lenState][:], 6)
			dist := slot
			if slot >= 4 {
				bits := uint(slot>>1) - 1
				dist = (2 | slot&1) << bits
				if slot < endPosModel {
					dist += rc.reverse(d.posSpecial[:], int(dist)-int(slot)-1, bits)
				} else {
					dist += rc.direct(bits-alignBits) << alignBits
					dist += rc.reverse(d.align[:], 0, alignBits)
				}
			}
			// LZMA2 chunks have no end marker, so this distance is
			// invalid here.
			if dist == 0xFFFFFFFF {
				return produced, errCorrupt
			}
			d.reps[0] = int(dist)
		}
		if !w.has(d.reps[0]) || d.reps[0] >= w.size {
			return produced, errCorrupt
		}
		n := w.repeat(d.reps[0], min(length, remaining-produced))
		produced += n
		if n < length {
			if produced < remaining {
				d.pendingLen = length - n
			} else {
				// The match runs past the chunk's declared size.
				return produced, errCorrupt
			}
		}
	}
	// Leave the range decoder normalized between calls, as the reference
	// decoder does, so a finished chunk has consumed all its input.
	rc.normalize()
	if rc.error {
		return produced, errCorrupt
	}
	return produced, nil
}
