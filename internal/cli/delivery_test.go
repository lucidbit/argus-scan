package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClosedReceiverIsOutputFailure(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "bundle")
	for _, tc := range []struct {
		input string
		args  []string
	}{
		{demoLog, []string{"-", "--json"}},
		{demoLog, []string{"-", "--jsonl"}},
		{demoLog, []string{"-", "--events"}},
		{demoLog, []string{"-", "--plain"}},
		{demoLog, []string{"-", "--share"}},
		{"unrecognized\n", []string{"-", "--json"}},
		{"unrecognized\n", []string{"-", "--json", "--strict"}},
		{"", []string{"--version"}},
		{"", []string{"--help"}},
		{demoLog, []string{"formats", "detect", "-"}},
		{demoLog, []string{"-", "--json", "-o", dir}},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			read, write, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer write.Close()
			if err := read.Close(); err != nil {
				t.Fatal(err)
			}
			var diag strings.Builder
			code := Run(context.Background(), tc.args, strings.NewReader(tc.input), write, &diag)
			if code != 1 || !strings.Contains(diag.String(), "argus:") {
				t.Errorf("exit %d, diagnostics %q", code, diag.String())
			}
			if tc.args[len(tc.args)-1] == dir {
				b, err := os.ReadFile(filepath.Join(dir, "report.json"))
				if err != nil || !json.Valid(b) {
					t.Fatalf("lost the completed bundle on stdout failure: %v", err)
				}
			}
		})
	}
}
