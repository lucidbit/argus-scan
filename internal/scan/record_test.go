package scan

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lucidbit/argus-scan/internal/logs"
)

func frameSample() logs.Request {
	return logs.Request{
		Time: time.Date(1960, 4, 5, 6, 7, 8, 987654321, time.UTC),
		IP:   "2001:db8::10", Peer: "192.0.2.9", Method: "GET", Path: "/demo", Query: "name=test",
		RequestID: "sample", IDKind: "cloudfront", EdgeAction: "allow", Precision: "nanosecond", Offset: 1 << 35,
		Status: 502, OriginStatus: 403, Size: 1 << 40, Referer: "example", Agent: "browser", User: "sample-user",
		File: "a.log", Host: "example.org", Point: "cloudfront", Forwarded: "2001:db8::10", DurationMS: 18,
		Scope: "1\x00cloudfront|example.org", Line: 789, FileNumber: 1, InputOrder: 10003, SourceBytes: 340,
		Headers: "x-cmd: whoami\n", Win32Status: 2148734208,
	}
}

func TestSortFrameRoundTrip(t *testing.T) {
	large := frameSample()
	large.Time = time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)
	large.Agent = strings.Repeat("abc", 70000)
	large.Status, large.Size = -1, -1
	large.HostInferred, large.QueryUnknown, large.TrailingQuestion, large.TargetUnknown = true, true, true, true
	samples := []logs.Request{frameSample(), large, {}, frameSample()}
	var data bytes.Buffer
	w := frameWriter{out: bufio.NewWriter(&data)}
	for _, r := range samples {
		if err := w.write(&r); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.out.Flush(); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReaderSize(&data, 256)
	var got logs.Request
	var saved []logs.Request
	for range samples {
		if err := readFrame(reader, &got); err != nil {
			t.Fatal(err)
		}
		saved = append(saved, got)
	}
	if !reflect.DeepEqual(samples, saved) || readFrame(reader, &got) != io.EOF {
		t.Fatal("lost or shared fields across frames")
	}
	for _, bad := range []logs.Request{{Edge: &logs.EdgeObservation{}}, {LinkedOrigin: &logs.OriginObservation{}}, {CatchAll: true}} {
		if !errors.Is(w.write(&bad), errFrame) {
			t.Fatal("post-sort record stored")
		}
	}
}

func TestDamagedFrameCannotPassAsEOF(t *testing.T) {
	var buf bytes.Buffer
	w := frameWriter{out: bufio.NewWriter(&buf)}
	r := frameSample()
	if w.write(&r) != nil || w.out.Flush() != nil {
		t.Fatal("encode")
	}
	test := func(b []byte) {
		t.Helper()
		for _, size := range []int{32, 4096} {
			err := readFrame(bufio.NewReaderSize(bytes.NewReader(b), size), &logs.Request{})
			if err == nil || err == io.EOF {
				t.Fatalf("accepted damaged frame, length %d", len(b))
			}
		}
	}
	data := buf.Bytes()
	for i := 1; i < len(data); i++ {
		test(data[:i])
	}
	for i := range data {
		data[i] ^= 0xff
		test(data)
		data[i] ^= 0xff
	}
}

func TestProviderDiskMergeMatchesMemory(t *testing.T) {
	source := "#Fields: date time c-ip cs-method cs-uri-stem sc-status x-edge-location x-host-header x-edge-request-id cs(User-Agent) time-taken\n"
	for i := 0; i < 11; i++ {
		source += "2026-12-10 06:30:01 192.0.2.10 GET /backup.sql 200 LAX1 shop.test - Client%201 0.024\n"
	}
	s := func(l limits) *Result {
		t.Helper()
		out, err := analyze(context.Background(), []logs.Input{{Path: "-"}}, strings.NewReader(source), nil, l, Options{SeparateFiles: true})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	l := defaults
	before := s(l)
	l.run, l.fanIn = 1, 2
	after := s(l)
	if !reflect.DeepEqual(before, after) || after.Stats.OriginKnown != 0 || len(after.Review.Incidents) != 1 {
		t.Fatal("disk merge changed evidence")
	}
	e := after.Review.Incidents[0].Checks[0].Evidence
	if e.Line != 2 || e.EdgeStatus == nil || *e.EdgeStatus != 200 || e.OriginStatus != 0 || e.Duration != 24 {
		t.Fatal(e)
	}
}

func FuzzDecodeFrame(f *testing.F) {
	f.Add(make([]byte, 28))
	f.Add([]byte{0xff, 0xff, 1})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxFrame {
			return
		}
		var r logs.Request
		if decodeFrame(data, &r) == nil && (r.Edge != nil || r.CatchAll || r.Time.Year() < 1 || r.Time.Year() > 9999) {
			t.Fatal("invalid decoded record")
		}
	})
}
