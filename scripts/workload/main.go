// Command workload generates only synthetic Combined log data. Use it
// outside the timed scan to keep generation out of the measurements.
package main

import (
	"compress/gzip"
	"flag"
	"fmt"
	"io"
	"os"
)

func main() {
	n := flag.Int("n", 1000000, "number of requests")
	profile := flag.String("profile", "distinct", "distinct, repeated, oneip or findings")
	flag.Parse()
	if err := generate(os.Stdout, *n, *profile); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func generate(out io.Writer, n int, profile string) error {
	switch profile {
	case "distinct", "repeated", "oneip", "findings":
	default:
		return fmt.Errorf("unknown profile %q", profile)
	}
	if n < 1 {
		return fmt.Errorf("request count must be positive")
	}
	z, err := gzip.NewWriterLevel(out, gzip.BestSpeed)
	if err != nil {
		return err
	}
	for i := 0; i < n; i++ {
		addr := i % 25000
		status := 200
		var path string
		switch profile {
		case "distinct":
			path = fmt.Sprintf("/news/%d?article=cat%d&page=%d", i, i, i%64)
		case "findings":
			path = "/.env"
			status = 403
			addr = i % 16000000
		default:
			path = fmt.Sprintf("/news/%d", i%100)
			if profile == "oneip" {
				addr = 0
			}
		}
		_, err = fmt.Fprintf(z, "10.%d.%d.%d - - [20/Nov/2026:10:%02d:05 +0000] \"GET %s HTTP/1.1\" %d 512 \"-\" \"ExampleReader/1.0\"\n", addr>>16, (addr>>8)&255, addr&255, 39-(i/25000)%40, path, status)
		if err != nil {
			return err
		}
	}
	return z.Close()
}
