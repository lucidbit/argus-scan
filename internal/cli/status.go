package cli

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lucidbit/argus-scan/internal/safe"
)

type status struct {
	stream         io.Writer
	columns, shown int
	stage          string
	last           time.Time
}

func newStatus(w io.Writer) *status {
	n, _ := strconv.Atoi(os.Getenv("COLUMNS"))
	if n <= 0 {
		n = 80
	}
	return &status{stream: w, columns: n}
}

func (s *status) show(stage, message string) {
	now := time.Now()
	if stage == s.stage && now.Sub(s.last) < 200*time.Millisecond {
		return
	}
	s.stage, s.last = stage, now
	line := fmt.Sprintf("  %-10s %s", stage, message)
	n := utf8.RuneCountInString(line)
	if limit := max(10, s.columns-1); n > limit {
		line = safe.Limit(line, limit-3) + "..."
		n = limit
	}
	fmt.Fprint(s.stream, "\r", line, strings.Repeat(" ", max(0, s.shown-n)))
	s.shown = n
}

func (s *status) done() {
	if s.shown > 0 {
		fmt.Fprint(s.stream, "\r", strings.Repeat(" ", s.shown), "\r")
	}
	s.stage, s.shown = "", 0
}

func asciiOnly() bool {
	for _, name := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if value := os.Getenv(name); value != "" {
			return value == "C" || value == "POSIX" || strings.Contains(strings.ToLower(value), "ascii")
		}
	}
	return false
}
