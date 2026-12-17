package logs

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func zipped(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestRotatedLogs(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "older"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"access":       zipped(t, "\ufeff"+sample+"\r\n"+sample+"\n"),
		"app.json":     []byte("ignored\n"),
		"older/access": []byte(sample),
		"bad.gz":       {31, 139, 12},
	} {
		if err := os.WriteFile(filepath.Join(root, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := Expand([]string{root})
	if err != nil {
		t.Fatal(err)
	}
	var refs []string
	stats, err := Read(context.Background(), files, nil, nil, func(r Request) error { refs = append(refs, r.Where()); return nil })
	if err != nil || stats.Requests != 3 || stats.Lines != 4 || len(stats.Files) != 4 || len(stats.Errors) != 1 ||
		!slices.Equal(stats.Unread, []string{filepath.Join(root, "app.json")}) {
		t.Fatalf("%v %+v", err, stats)
	}
	want := []string{filepath.Join(root, "access:1"), filepath.Join(root, "access:2"), filepath.Join(root, "older/access:1")}
	if !slices.Equal(refs, want) {
		t.Errorf("%v want %v", refs, want)
	}
}

func TestStdinAndPhysicalLineNumbers(t *testing.T) {
	data := sample + "\n" + strings.Repeat("x", MaxLine+25) + sample + "\n" + sample + "\n" + strings.Repeat("y", MaxLine+1)
	var refs []string
	stats, err := Read(context.Background(), []Input{{Path: "-"}}, bytes.NewReader(zipped(t, data)), nil, func(r Request) error { refs = append(refs, r.Where()); return nil })
	if err != nil || stats.Lines != 4 || stats.Requests != 2 || !slices.Equal(refs, []string{"<stdin>:1", "<stdin>:3"}) {
		t.Errorf("%v %+v %v", err, stats, refs)
	}
}

func TestPartialGzip(t *testing.T) {
	data := zipped(t, sample+"\n")
	data[len(data)-1] ^= 1
	s, err := Read(context.Background(), []Input{{Path: "-"}}, bytes.NewReader(data), nil, func(Request) error { return nil })
	if err != nil || s.Requests != 1 || s.Errors["-"] == "" {
		t.Fatalf("%v %+v", err, s)
	}
}

func TestProgressAndCancellation(t *testing.T) {
	input := []Input{{Path: "-"}}
	updates := []string{}
	s, err := Read(context.Background(), input, strings.NewReader(strings.Repeat(sample+"\n", 5000)), func(stage, msg string) { updates = append(updates, stage+" "+msg) }, func(Request) error { return nil })
	if err != nil || s.Requests != 5000 || len(updates) != 2 || !strings.Contains(updates[1], "4,096 lines") {
		t.Fatalf("%+v %v", updates, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = Read(ctx, input, nil, nil, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestDecompressionBudget(t *testing.T) {
	remaining := int64(12)
	data := bytes.NewReader(zipped(t, strings.Repeat("x", MaxLine+1)))
	err := readFile(context.Background(), Input{Path: "-"}, data, &remaining, func([]byte, int64) error { t.Fatal("unexpected partial record"); return nil })
	if !errors.Is(err, errExpanded) {
		t.Error(err)
	}
}

func TestIdlePipeCancellation(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := Read(ctx, []Input{{Path: "-"}}, reader, nil, func(Request) error { cancel(); return nil })
		done <- err
	}()
	if _, err := writer.WriteString(sample + "\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("scan stayed blocked on stdin")
	}
}
