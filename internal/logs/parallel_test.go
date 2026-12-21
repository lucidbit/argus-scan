package logs

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// mixedLog changes layout mid-file, so header lines must reach the parser
// in order while data lines parse on workers.
func mixedLog() string {
	var b strings.Builder
	for i := 0; i < 2500; i++ {
		fmt.Fprintf(&b, "192.0.2.%d - - [10/Nov/2026:10:%02d:%02d +0000] \"GET /a/%d HTTP/1.1\" 200 %d \"-\" \"curl/8\"\n", i%250+1, i/60%60, i%60, i, i)
	}
	b.WriteString("#Software: Microsoft Internet Information Services 10.0\n#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status\n")
	for i := 0; i < 1500; i++ {
		fmt.Fprintf(&b, "2026-11-10 11:%02d:%02d 198.51.100.%d GET /w/%d - 404\n", i/60%60, i%60, i%250+1, i)
	}
	b.WriteString("\n#Fields: date time cs-uri-stem c-ip sc-status cs-method cs-uri-query\n")
	for i := 0; i < 1500; i++ {
		fmt.Fprintf(&b, "2026-11-10 12:%02d:%02d /x/%d 203.0.113.%d 500 POST q=%d\n", i/60%60, i%60, i, i%250+1, i)
		if i == 700 {
			b.WriteString("not a log line\n")
		}
	}
	for i := 0; i < 300; i++ {
		fmt.Fprintf(&b, `{"time":"2026-11-10T13:00:%02dZ","remote_addr":"192.0.2.9","request_method":"GET","request_uri":"/j/%d","status":200}`+"\n", i%60, i)
	}
	// Exports whose header sets the columns, and a second header that
	// reorders them.
	b.WriteString("time,client_ip,method,url,status,user_agent\n")
	for i := 0; i < 2100; i++ {
		fmt.Fprintf(&b, "2026-11-10T14:%02d:%02dZ,192.0.2.%d,GET,/c/%d,200,\"curl/8 (a, b)\"\n", i/60%60, i%60, i%250+1, i)
	}
	b.WriteString("status,url,method,client_ip,time\n")
	for i := 0; i < 1100; i++ {
		fmt.Fprintf(&b, "302,/d/%d,POST,198.51.100.%d,2026-11-10T15:%02d:%02dZ\n", i, i%250+1, i/60%60, i%60)
	}
	return b.String()
}

// tsvLog is a tab-separated export, which keeps one layout per file.
func tsvLog() string {
	var b strings.Builder
	b.WriteString("time\tclient_ip\tmethod\turl\tstatus\n")
	for i := 0; i < 1300; i++ {
		fmt.Fprintf(&b, "2026-11-10T16:%02d:%02dZ\t203.0.113.%d\tGET\t/t/%d\t404\n", i/60%60, i%60, i%250+1, i)
	}
	return b.String()
}

// serialParse reads a log with one parser, as a serial read does.
func serialParse(log string) []seen {
	var want []seen
	p := Parser{}
	offset := int64(0)
	for i, line := range strings.SplitAfter(log, "\n") {
		if line == "" {
			break
		}
		if r, format := p.Parse(strings.TrimRight(line, "\n")); format != "" && format != "header" {
			want = append(want, seen{i + 1, offset, r.URI(), r.IP, r.Status})
		}
		offset += int64(len(line))
	}
	return want
}

// pipelineParse reads a log through the pipeline alone.
func pipelineParse(t *testing.T, log string) ([]seen, int) {
	var got []seen
	p := Parser{}
	pipeline := newParsePipeline(&p, func(parsed parsedLine) error {
		if parsed.format != "" && parsed.format != "header" {
			got = append(got, seen{parsed.line, parsed.start, parsed.request.URI(), parsed.request.IP, parsed.request.Status})
		}
		return nil
	})
	offset := int64(0)
	for i, line := range strings.SplitAfter(log, "\n") {
		if line == "" {
			break
		}
		if err := pipeline.add(strings.TrimRight(line, "\n"), i+1, offset); err != nil {
			t.Fatal(err)
		}
		offset += int64(len(line))
	}
	if err := pipeline.finish(); err != nil {
		t.Fatal(err)
	}
	return got, pipeline.reparsed
}

// Header lines reach the live parser in order, so no batch needs a
// second parse. When a header escapes that check, the consumer parses the
// batches after it again, and the result is still that of a serial read.
func TestParallelParseFollowsHeaders(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
	check := changesState
	defer func() { changesState = check }()
	for _, log := range []string{mixedLog(), tsvLog()} {
		want := serialParse(log)
		changesState = check
		got, reparsed := pipelineParse(t, log)
		if !slices.Equal(got, want) || reparsed != 0 {
			t.Fatalf("%d of %d requests, %d batches parsed again", len(got), len(want), reparsed)
		}
		changesState = func(string) bool { return false }
		got, reparsed = pipelineParse(t, log)
		if !slices.Equal(got, want) || reparsed == 0 {
			t.Fatalf("missed headers: %d of %d requests, %d batches parsed again", len(got), len(want), reparsed)
		}
	}
}

func TestMayBeDelimitedHeader(t *testing.T) {
	for line, want := range map[string]bool{
		"time,client_ip,method,url,status":                      true,
		`"_time","clientip","method","uri","status"`:            true,
		"TimeGenerated [UTC],clientIP_s,requestUri_s":           true,
		"time\tclient_ip\tmethod":                               true,
		"2026-11-10T14:00:00Z,192.0.2.1,GET,/,200":              false,
		`192.0.2.1 - - [10/Nov/2026:10:00:00 +0000] "GET /a,b"`: false,
		`{"time":"2026-11-10T13:00:00Z","status":200}`:          false,
		"no separator at all":                                   false,
	} {
		if got := mayBeDelimitedHeader(line); got != want {
			t.Errorf("%q: %v", line, got)
		}
	}
	for _, line := range []string{"@timestamp,source.ip,url.original", `"Client IP"	"Request URI"	"Time"`} {
		if !mayBeDelimitedHeader(line) {
			t.Errorf("%q: not a header", line)
		}
	}
	syslog := `Nov 10 10:00:00 web nginx: 192.0.2.1 - - [10/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "Mozilla/5.0 (X11, Linux)"`
	if mayBeDelimitedHeader(syslog) {
		t.Error("a syslog record")
	}
}

type seen struct {
	line   int
	offset int64
	target string
	ip     string
	status int
}

func TestParallelParseMatchesSerial(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
	log := mixedLog()
	want := serialParse(log)
	var got []seen
	stats, err := ReadSelected(context.Background(), []Input{{Path: "-"}}, strings.NewReader(log), nil, Selection{}, func(r Request) error {
		got = append(got, seen{r.Line, r.Offset, r.URI(), r.IP, r.Status})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) || stats.Skipped != 2 || stats.Files[0].Headers != 5 {
		t.Fatalf("%d of %d requests, %d skipped, %d headers", len(got), len(want), stats.Skipped, stats.Files[0].Headers)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("request %d: %+v, want %+v", i, got[i], want[i])
		}
	}
}

// On one core the pipeline parses each line as it comes, with the same
// result.
func TestSerialParse(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	for _, log := range []string{mixedLog(), tsvLog()} {
		if got, _ := pipelineParse(t, log); !slices.Equal(got, serialParse(log)) {
			t.Fatal("serial pipeline differs")
		}
	}
	stop := errors.New("enough")
	calls := 0
	_, err := ReadSelected(context.Background(), []Input{{Path: "-"}}, strings.NewReader(mixedLog()), nil, Selection{}, func(Request) error {
		if calls++; calls == 3000 {
			return stop
		}
		return nil
	})
	if !errors.Is(err, stop) || calls != 3000 {
		t.Fatalf("%v after %d requests", err, calls)
	}
}

// Long lines end a batch early, so queued batches hold little text.
func TestParseBatchBounds(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
	p := Parser{}
	pipeline := newParsePipeline(&p, func(parsedLine) error { return nil })
	long := strings.Repeat("x", parseBatchBytes/2)
	for i := 1; i <= 2; i++ {
		if err := pipeline.add(long, i, 0); err != nil {
			t.Fatal(err)
		}
	}
	if pipeline.current != nil {
		t.Errorf("a batch of %d bytes is still filling", pipeline.current.bytes)
	}
	if err := pipeline.finish(); err != nil {
		t.Fatal(err)
	}
}

func TestParallelParseStopsOnError(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
	stop := errors.New("enough")
	calls := 0
	_, err := ReadSelected(context.Background(), []Input{{Path: "-"}}, strings.NewReader(mixedLog()), nil, Selection{}, func(Request) error {
		calls++
		if calls == 3000 {
			return stop
		}
		return nil
	})
	if !errors.Is(err, stop) || calls != 3000 {
		t.Fatalf("%v after %d requests", err, calls)
	}
}
