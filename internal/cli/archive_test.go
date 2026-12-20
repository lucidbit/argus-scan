package cli

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArchiveCommands(t *testing.T) {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	f, _ := w.Create("site/access.log")
	f.Write([]byte(demoLog))
	w.Close()
	path := filepath.Join(t.TempDir(), "logs.zip")
	os.WriteFile(path, b.Bytes(), 0o600)
	code, out, diag := invoke("", path, "--plain")
	if code != 2 || !strings.Contains(out, "logs.zip") {
		t.Fatalf("%d %s %s", code, out, diag)
	}
	member := path + "!/site/access.log"
	sum := sha256.Sum256([]byte(demoLog))
	code, out, diag = invoke("", "show", hex.EncodeToString(sum[:])+":1", member)
	if first, _, _ := strings.Cut(demoLog, "\n"); code != 0 || strings.TrimSpace(out) != strings.TrimSpace(first) {
		t.Errorf("show: %d %q %s", code, out, diag)
	}
	if code, out, _ := invoke("", "formats", "detect", path); code != 0 || !strings.Contains(out, "Formats") {
		t.Errorf("formats: %d %s", code, out)
	}
	if code, _, diag := invoke("", "show", hex.EncodeToString(sum[:])+":1", path); code != 1 || !strings.Contains(diag, "Name a member") {
		t.Errorf("show on an archive: %d %s", code, diag)
	}
	// A report never replaces the archive that holds a member to scan.
	named := filepath.Join(filepath.Dir(path), "evidence.json")
	os.WriteFile(named, b.Bytes(), 0o600)
	if code, _, diag := invoke("", named+"!/site/access.log", "-o", named); code != 1 || !strings.Contains(diag, "holds logs to scan") {
		t.Errorf("report over its archive: %d %s", code, diag)
	}
	if kept, _ := os.ReadFile(named); !bytes.Equal(kept, b.Bytes()) {
		t.Error("archive replaced")
	}
}
