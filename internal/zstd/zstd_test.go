package zstd

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func sample(size int, seed int64) []byte {
	rng := rand.New(rand.NewSource(seed))
	var b bytes.Buffer
	for b.Len() < size {
		switch rng.Intn(12) {
		case 0:
			junk := make([]byte, rng.Intn(3000))
			rng.Read(junk)
			b.Write(junk)
		case 1:
			b.WriteString(strings.Repeat("ab", rng.Intn(5000)))
		case 2:
			b.Write(bytes.Repeat([]byte{'z'}, rng.Intn(200000)))
		default:
			fmt.Fprintf(&b, "192.0.2.%d - - [10/Nov/2026:10:%02d:%02d +0000] \"GET /p/%d?q=%x HTTP/1.1\" %d %d \"-\" \"Mozilla/5.0\"\n",
				rng.Intn(255), rng.Intn(60), rng.Intn(60), rng.Intn(5000), rng.Int63(), []int{200, 404, 500}[rng.Intn(3)], rng.Intn(1e6))
		}
	}
	return b.Bytes()[:size]
}

func compress(t *testing.T, data []byte, args ...string) []byte {
	t.Helper()
	cmd := exec.Command("zstd", append([]string{"-q", "-c"}, args...)...)
	cmd.Stdin = bytes.NewReader(data)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("zstd %v: %v", args, err)
	}
	return out
}

func decode(compressed []byte, readSize int) ([]byte, error) {
	r, err := NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	buf := make([]byte, readSize)
	for {
		n, err := r.Read(buf)
		out.Write(buf[:n])
		if errors.Is(err, io.EOF) {
			return out.Bytes(), nil
		}
		if err != nil {
			return out.Bytes(), err
		}
	}
}

func needZstd(t *testing.T) {
	if _, err := exec.LookPath("zstd"); err != nil {
		t.Skip("zstd is not installed")
	}
}

func TestAgainstZstd(t *testing.T) {
	needZstd(t)
	data := sample(4<<20, 1)
	small := sample(90000, 2)
	cases := map[string][]string{}
	for level := 1; level <= 19; level++ {
		cases[fmt.Sprintf("-%d", level)] = []string{fmt.Sprintf("-%d", level)}
	}
	for level := 20; level <= 22; level++ {
		cases[fmt.Sprintf("--ultra -%d", level)] = []string{"--ultra", fmt.Sprintf("-%d", level)}
	}
	for fast := 1; fast <= 5; fast++ {
		cases[fmt.Sprintf("--fast=%d", fast)] = []string{fmt.Sprintf("--fast=%d", fast)}
	}
	for strategy := 1; strategy <= 9; strategy++ {
		cases[fmt.Sprintf("strategy %d", strategy)] = []string{fmt.Sprintf("--zstd=strategy=%d", strategy)}
	}
	cases["1 KiB window"] = []string{"--zstd=wlog=10"}
	cases["long"] = []string{"--long=27"}
	cases["no checksum"] = []string{"--no-check"}
	cases["no content size"] = []string{"--no-content-size"}
	cases["threads"] = []string{"-T4", "-19"}
	for name, args := range cases {
		for _, input := range [][]byte{data, small, nil, []byte("x"), bytes.Repeat([]byte("y"), 300000)} {
			compressed := compress(t, input, args...)
			for _, readSize := range []int{1 << 16, 7, 1} {
				if readSize < 8 && len(input) > 100000 {
					continue
				}
				got, err := decode(compressed, readSize)
				if err != nil || !bytes.Equal(got, input) {
					t.Fatalf("%s, %d-byte reads: %v, %d of %d bytes", name, readSize, err, len(got), len(input))
				}
			}
		}
	}
	// compress feeds zstd through a pipe, so its frames leave the content
	// size out. A file's frames record it, and a small file's frame is a
	// single segment whose window is its content.
	dir := t.TempDir()
	for i, input := range [][]byte{data, small, []byte("x"), nil} {
		path := filepath.Join(dir, fmt.Sprintf("in%d", i))
		os.WriteFile(path, input, 0o600)
		out, err := exec.Command("zstd", "-q", "-c", "-6", path).Output()
		if err != nil {
			t.Fatal(err)
		}
		if got, err := decode(out, 1<<16); err != nil || !bytes.Equal(got, input) {
			t.Fatalf("file of %d bytes: %v", len(input), err)
		}
	}
	// Concatenated frames with skippable frames before, between and after.
	skip := func(n int) []byte {
		b := binary.LittleEndian.AppendUint32(nil, skippableMagic+uint32(n%16))
		return append(binary.LittleEndian.AppendUint32(b, uint32(n)), make([]byte, n)...)
	}
	joined := bytes.Join([][]byte{skip(5), compress(t, small, "-3"), skip(0), compress(t, data[:200000], "-19", "--no-check"), skip(70000)}, nil)
	if got, err := decode(joined, 1<<16); err != nil || !bytes.Equal(got, append(append([]byte{}, small...), data[:200000]...)) {
		t.Fatalf("concatenated: %v", err)
	}
}

func TestRefusesDictionaries(t *testing.T) {
	needZstd(t)
	dir := t.TempDir()
	var samples []string
	for i := 0; i < 40; i++ {
		p := filepath.Join(dir, fmt.Sprintf("s%d", i))
		os.WriteFile(p, sample(4000, int64(i)), 0o600)
		samples = append(samples, p)
	}
	dict := filepath.Join(dir, "dict")
	if out, err := exec.Command("zstd", append([]string{"-q", "--train", "-o", dict}, samples...)...).CombinedOutput(); err != nil {
		t.Skip("dictionary training failed:", string(out))
	}
	if _, err := decode(compress(t, sample(5000, 99), "-D", dict), 1<<16); err == nil || !strings.Contains(err.Error(), "dictionary") {
		t.Fatalf("dictionary frame: %v", err)
	}
}

func TestCorruptionIsDetected(t *testing.T) {
	needZstd(t)
	input := sample(300000, 3)
	for _, args := range [][]string{{"-3"}, {"-19"}, {"--fast=3"}} {
		compressed := compress(t, input, args...)
		rng := rand.New(rand.NewSource(4))
		for trial := 0; trial < 400; trial++ {
			damaged := bytes.Clone(compressed)
			i := rng.Intn(len(damaged))
			damaged[i] ^= byte(1 + rng.Intn(255))
			if got, err := decode(damaged, 1<<15); err == nil && !bytes.Equal(got, input) {
				t.Fatalf("%v: damage at %d returned wrong data without an error", args, i)
			}
		}
		for _, cut := range []int{0, 3, 5, 9, len(compressed) / 2, len(compressed) - 4, len(compressed) - 1} {
			if _, err := decode(compressed[:cut], 1<<15); err == nil {
				t.Errorf("%v: truncation at %d accepted", args, cut)
			}
		}
	}
}

func TestXXH64(t *testing.T) {
	// Published XXH64 values with seed 0. Longer inputs are covered by the
	// content checksums of the frames above.
	for input, want := range map[string]uint64{
		"":    0xEF46DB3751D8E999,
		"a":   0xD24EC4F1A98C6E5B,
		"abc": 0x44BC2CF5AD770999,
		"Nobody inspects the spammish repetition": 0xFBCEA83C8A378BF1,
	} {
		var h xxh64
		h.reset()
		// Split writes exercise the buffered path.
		for _, c := range []byte(input) {
			h.Write([]byte{c})
		}
		if got := h.sum(); got != want {
			t.Errorf("%q: %x, want %x", input, got, want)
		}
	}
}

func FuzzReader(f *testing.F) {
	if _, err := exec.LookPath("zstd"); err == nil {
		for _, args := range [][]string{{"-1"}, {"-19"}, {"--zstd=wlog=10"}} {
			cmd := exec.Command("zstd", append([]string{"-q", "-c"}, args...)...)
			cmd.Stdin = bytes.NewReader(sample(5000, 9))
			if out, err := cmd.Output(); err == nil {
				f.Add(out)
			}
		}
	}
	f.Add([]byte{0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x00, 0x01, 0x00, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := NewReader(bytes.NewReader(data))
		if err != nil {
			return
		}
		io.Copy(io.Discard, io.LimitReader(r, 1<<24))
	})
}
