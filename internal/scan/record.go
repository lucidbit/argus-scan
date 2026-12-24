package scan

import (
	"bufio"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"time"

	"github.com/lucidbit/argus-scan/internal/logs"
)

// The files are private to one sort. Each frame has a length and CRC,
// thirteen signed integers, then lengths and the corresponding string bytes.
// Encoding the already parsed values avoids reflection and one allocation
// per string on every pass. The original evidence stays in the input.
const maxFrame = 8 << 20

var errFrame = errors.New("invalid temporary sort record")

func textFields(r *logs.Request) [18]*string {
	return [18]*string{&r.Scope, &r.IP, &r.Method, &r.Path, &r.Query,
		&r.Peer, &r.RequestID, &r.IDKind, &r.EdgeAction, &r.Precision,
		&r.Referer, &r.Agent, &r.User, &r.File, &r.Host, &r.Point, &r.Forwarded, &r.Headers,
	}
}

type frameWriter struct {
	out *bufio.Writer
	buf []byte
}

func (w *frameWriter) write(r *logs.Request) error {
	// Scope can include a file partition, so it must survive independently
	// of host and observation point. Joins and baselines run after the sort.
	if r.Edge != nil || r.LinkedOrigin != nil || r.CatchAll {
		return errFrame
	}
	var flags int64
	if r.QueryUnknown {
		flags |= 1
	}
	if r.TrailingQuestion {
		flags |= 2
	}
	if r.HostInferred {
		flags |= 4
	}
	if r.TargetUnknown {
		flags |= 8
	}
	b := append(w.buf[:0], make([]byte, 8)...)
	for _, n := range [...]int64{r.Time.Unix(), int64(r.Time.Nanosecond()), r.Offset, int64(r.Status),
		r.Size, r.DurationMS, int64(r.OriginStatus), int64(r.Line), int64(r.FileNumber),
		int64(r.InputOrder), int64(r.SourceBytes), r.Win32Status, flags} {
		b = binary.AppendVarint(b, n)
	}
	fields := textFields(r)
	for _, s := range fields {
		b = binary.AppendUvarint(b, uint64(len(*s)))
	}
	for _, s := range fields {
		b = append(b, (*s)...)
	}
	if len(b)-8 > maxFrame {
		return errFrame
	}
	binary.LittleEndian.PutUint32(b, uint32(len(b)-8))
	binary.LittleEndian.PutUint32(b[4:], crc32.ChecksumIEEE(b[8:]))
	w.buf = b
	_, err := w.out.Write(b)
	return err
}

// EOF is valid only between frames. Invalid lengths must never cause
// unbounded reads or allow a truncated frame to look like the end of a run.
func readFrame(in *bufio.Reader, r *logs.Request) error {
	h, err := in.Peek(8)
	if err != nil {
		if err == io.EOF && len(h) > 0 {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	size := int(binary.LittleEndian.Uint32(h))
	crc := binary.LittleEndian.Uint32(h[4:])
	in.Discard(8)
	if size <= 0 || size > maxFrame {
		return errFrame
	}
	var data []byte
	if size <= in.Size() {
		data, err = in.Peek(size)
		if err == nil {
			defer in.Discard(size)
		}
	} else {
		data = make([]byte, size)
		_, err = io.ReadFull(in, data)
	}
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	if err != nil {
		return err
	}
	if crc32.ChecksumIEEE(data) != crc {
		return errFrame
	}
	return decodeFrame(data, r)
}

func decodeFrame(data []byte, r *logs.Request) error {
	var v [13]int64
	for i := range v {
		n, used := binary.Varint(data)
		if used <= 0 {
			return errFrame
		}
		v[i], data = n, data[used:]
	}
	if v[0] < -62135596800 || v[0] >= 253402300800 || v[1] < 0 || v[1] >= 1e9 ||
		v[2] < 0 || v[7] < 0 || v[8] < 0 || v[9] < 0 || v[10] < 0 || v[10] > logs.MaxLine || v[11] < 0 || v[12] < 0 || v[12] > 15 {
		return errFrame
	}
	*r = logs.Request{Time: time.Unix(v[0], v[1]).UTC(), Offset: v[2], Status: int(v[3]),
		Size: v[4], DurationMS: v[5], OriginStatus: int(v[6]),
		Line: int(v[7]), FileNumber: int(v[8]), InputOrder: int(v[9]), SourceBytes: int(v[10]), Win32Status: v[11], QueryUnknown: v[12]&1 != 0, TrailingQuestion: v[12]&2 != 0, HostInferred: v[12]&4 != 0, TargetUnknown: v[12]&8 != 0}
	var lengths [18]int
	total := 0
	for i := range lengths {
		n, used := binary.Uvarint(data)
		if used <= 0 || n > uint64(len(data)) {
			return errFrame
		}
		lengths[i] = int(n)
		total += int(n)
		data = data[used:]
	}
	if total != len(data) {
		return errFrame
	}
	// Small records use one owned allocation. On unusually large rows,
	// keep fields separate so retaining a short value cannot pin megabytes.
	if total > 4096 {
		for i, field := range textFields(r) {
			*field = string(data[:lengths[i]])
			data = data[lengths[i]:]
		}
		return nil
	}
	text := string(data)
	for i, field := range textFields(r) {
		end := lengths[i]
		*field, text = text[:end], text[end:]
	}
	return nil
}
