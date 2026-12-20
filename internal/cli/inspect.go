package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/lucidbit/argus-scan/internal/logs"
)

func inspect(ctx context.Context, args []string, stdin io.Reader, out io.Writer) error {
	if len(args) != 3 || args[2] == "--share" {
		return errors.New("use argus formats detect FILE or argus show SHA256:LINE FILE")
	}
	files, err := logs.Expand(args[2:])
	if err != nil {
		return err
	}
	if len(files) != 1 {
		return errors.New("specify one input file")
	}
	if args[0] == "show" {
		digest, n, _ := strings.Cut(args[1], ":")
		line, err := strconv.Atoi(n)
		if _, bad := hex.DecodeString(digest); bad != nil || len(digest) != 64 || err != nil || line < 1 {
			return errors.New("expected a SHA-256 digest and positive line number joined by ':'")
		}
		text, err := logs.VerifiedLine(ctx, files[0], stdin, digest, line)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, text)
		return err
	}
	if args[1] != "detect" {
		return errors.New("use argus formats detect FILE")
	}
	s, err := logs.Inspect(ctx, files[0], stdin)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "Sampled %d lines, %d headers and %d unrecognized lines.\nFormats %s\nAvailable fields %s\n",
		s.Lines, s.Headers, s.Skipped, counts(s.Formats), counts(s.Available))
	if err != nil {
		return err
	}
	if len(s.Formats) != 1 || s.Skipped*20 > s.Lines-s.Headers {
		return errors.New("mixed or uncertain sample. Review the layout and specify --format for one supported format")
	}
	return nil
}

// counts lists each name with its count, such as "combined:2 csv:1", in
// name order, or "none".
func counts(m map[string]int) string {
	if len(m) == 0 {
		return "none"
	}
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	slices.Sort(names)
	for i, name := range names {
		names[i] = name + ":" + strconv.Itoa(m[name])
	}
	return strings.Join(names, " ")
}
