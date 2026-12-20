package xz

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os/exec"
	"strings"
	"testing"
)

// sample mixes log lines, repeats and incompressible bytes, so encoders
// emit literals, long matches, repeated distances and stored chunks.
func sample(size int, seed int64) []byte {
	rng := rand.New(rand.NewSource(seed))
	var b bytes.Buffer
	for b.Len() < size {
		switch rng.Intn(10) {
		case 0:
			junk := make([]byte, rng.Intn(3000))
			rng.Read(junk)
			b.Write(junk)
		case 1:
			b.WriteString(strings.Repeat("ab", rng.Intn(5000)))
		default:
			fmt.Fprintf(&b, "192.0.2.%d - - [10/Nov/2026:10:%02d:%02d +0000] \"GET /p/%d?q=%x HTTP/1.1\" %d %d \"-\" \"Mozilla/5.0\"\n",
				rng.Intn(255), rng.Intn(60), rng.Intn(60), rng.Intn(5000), rng.Int63(), []int{200, 404, 500}[rng.Intn(3)], rng.Intn(1e6))
		}
	}
	return b.Bytes()[:size]
}

func compress(t *testing.T, data []byte, args ...string) []byte {
	t.Helper()
	cmd := exec.Command("xz", append([]string{"-c", "-q"}, args...)...)
	cmd.Stdin = bytes.NewReader(data)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("xz %v: %v", args, err)
	}
	return out
}

// decode reads with a fixed read size, so small reads exercise the output
// limit and matches cut at it.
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

func TestAgainstXZ(t *testing.T) {
	if _, err := exec.LookPath("xz"); err != nil {
		t.Skip("xz is not installed")
	}
	data := sample(3<<20, 1)
	small := sample(70000, 2)
	cases := map[string][]string{}
	for level := 0; level <= 9; level++ {
		cases[fmt.Sprintf("-%d", level)] = []string{fmt.Sprintf("-%d", level)}
	}
	cases["-9e"] = []string{"-9e"}
	for _, check := range []string{"none", "crc32", "crc64", "sha256"} {
		cases["check "+check] = []string{"--check=" + check}
	}
	cases["blocks"] = []string{"--block-size=100KiB"}
	cases["small dictionary"] = []string{"--lzma2=dict=4KiB"}
	cases["lc lp pb"] = []string{"--lzma2=preset=6,lc=0,lp=4,pb=0"}
	cases["lc4"] = []string{"--lzma2=preset=6,lc=4,lp=0,pb=4"}
	cases["fast mode"] = []string{"--lzma2=preset=6,mode=fast,nice=8"}
	for name, args := range cases {
		for _, input := range [][]byte{data, small} {
			compressed := compress(t, input, args...)
			for _, readSize := range []int{1 << 16, 1, 7, 4096} {
				if readSize == 1 && len(input) > 100000 {
					continue
				}
				got, err := decode(compressed, readSize)
				if err != nil || !bytes.Equal(got, input) {
					t.Fatalf("%s, %d-byte reads: %v, %d of %d bytes", name, readSize, err, len(got), len(input))
				}
			}
		}
	}
	// Concatenated streams, with stream padding between and after them.
	a, b := compress(t, small, "-6"), compress(t, data[:100000], "--check=sha256")
	joined := append(append(append(append([]byte{}, a...), 0, 0, 0, 0), b...), 0, 0, 0, 0)
	if got, err := decode(joined, 1<<16); err != nil || !bytes.Equal(got, append(append([]byte{}, small...), data[:100000]...)) {
		t.Fatalf("concatenated: %v", err)
	}
	if got, err := decode(compress(t, nil), 1<<16); err != nil || len(got) != 0 {
		t.Fatalf("empty: %v %d", err, len(got))
	}
}

// Damage anywhere is reported, never returned as data.
func TestCorruptionIsDetected(t *testing.T) {
	if _, err := exec.LookPath("xz"); err != nil {
		t.Skip("xz is not installed")
	}
	input := sample(200000, 3)
	for _, check := range []string{"crc32", "crc64", "sha256", "none"} {
		compressed := compress(t, input, "--check="+check, "--block-size=50KiB")
		rng := rand.New(rand.NewSource(4))
		for trial := 0; trial < 300; trial++ {
			damaged := bytes.Clone(compressed)
			i := rng.Intn(len(damaged))
			damaged[i] ^= byte(1 + rng.Intn(255))
			got, err := decode(damaged, 1<<15)
			// Without a check, damage to stored bytes cannot be seen.
			if err == nil && !bytes.Equal(got, input) && check != "none" {
				t.Fatalf("check %s: damage at %d returned wrong data without an error", check, i)
			}
		}
		for _, cut := range []int{0, 5, 12, 40, len(compressed) / 2, len(compressed) - 13, len(compressed) - 1} {
			if _, err := decode(compressed[:cut], 1<<15); err == nil {
				t.Errorf("check %s: truncation at %d accepted", check, cut)
			}
		}
	}
}

func FuzzReader(f *testing.F) {
	for _, s := range []string{
		"\xfd7zXZ\x00\x00\x00\xff\x12\xd9A\x00\x00\x00\x00\x1c\xdfD!\x1f\xb6\xf3}\x01\x00\x00\x00\x00\x04YZ",
	} {
		f.Add([]byte(s))
	}
	if _, err := exec.LookPath("xz"); err == nil {
		for _, args := range [][]string{{"-0"}, {"--check=sha256"}, {"--lzma2=dict=4KiB,lc=0,lp=4"}} {
			cmd := exec.Command("xz", append([]string{"-c"}, args...)...)
			cmd.Stdin = bytes.NewReader(sample(3000, 9))
			if out, err := cmd.Output(); err == nil {
				f.Add(out)
			}
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := NewReader(bytes.NewReader(data))
		if err != nil {
			return
		}
		io.Copy(io.Discard, io.LimitReader(r, 1<<24))
	})
}
