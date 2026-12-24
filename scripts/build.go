// Command build creates portable, reproducible Argus binaries and ZIPs.
// Run "go run ./scripts" at a clean repository root.
package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/lucidbit/argus-scan/internal/report"
)

type platform struct{ os, arch string }

var targets = []platform{
	{"linux", "amd64"}, {"linux", "arm64"},
	{"windows", "amd64"}, {"windows", "arm64"},
	{"darwin", "amd64"}, {"darwin", "arm64"},
}

func main() {
	if err := build(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func build() error {
	const dist = "dist"
	if err := os.MkdirAll(dist, 0755); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(dist, ".build-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	var checks bytes.Buffer
	var files []string
	for _, target := range targets {
		base := "argus-" + target.os + "-" + target.arch
		suffix := ""
		if target.os == "windows" {
			suffix = ".exe"
		}
		name := base + suffix
		binary := filepath.Join(stage, name)
		cmd := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", binary, "./cmd/argus")
		cmd.Env = append(os.Environ(), "GOOS="+target.os, "GOARCH="+target.arch, "GOAMD64=v1", "CGO_ENABLED=0", "GOPROXY=off", "GOWORK=off")
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("building %s: %w", name, err)
		}
		info, err := buildinfo.ReadFile(binary)
		if err != nil {
			return err
		}
		config := map[string]string{}
		for _, s := range info.Settings {
			config[s.Key] = s.Value
		}
		if config["GOOS"] != target.os || config["GOARCH"] != target.arch || config["CGO_ENABLED"] != "0" {
			return fmt.Errorf("incorrect build settings for %s", name)
		}
		sbom := base + ".cdx.json"
		if err := inventory(filepath.Join(stage, sbom), binary, info); err != nil {
			return err
		}
		pack := base + "-v" + report.Version + ".zip"
		if err := archive(filepath.Join(stage, pack), binary, "argus"+suffix, filepath.Join(stage, sbom)); err != nil {
			return err
		}
		for _, item := range []string{name, pack, sbom} {
			raw, err := os.ReadFile(filepath.Join(stage, item))
			if err != nil {
				return err
			}
			fmt.Fprintf(&checks, "%x  %s\n", sha256.Sum256(raw), item)
			files = append(files, item)
		}
		fmt.Println("Built", name, "and", pack)
	}
	if err := os.WriteFile(filepath.Join(stage, "SHA256SUMS"), checks.Bytes(), 0644); err != nil {
		return err
	}
	for _, file := range append(files, "SHA256SUMS") {
		if err := os.Rename(filepath.Join(stage, file), filepath.Join(dist, file)); err != nil {
			return err
		}
	}
	fmt.Println("Build host", runtime.GOOS, runtime.GOARCH)
	return nil
}

type archived struct {
	from, to string
	mode     os.FileMode
}

func archive(path, binary, executable, sbom string) error {
	const artexEvidence = "internal/frameworks/catalog/artex/evidence.json"
	const exploitCatalog = "internal/exploits/catalog/README.md"
	// Ship every exploit signature, sorted, so the ZIP stays reproducible.
	signatures, err := filepath.Glob("internal/exploits/catalog/*/signature.json")
	if err != nil || len(signatures) == 0 {
		return fmt.Errorf("listing the exploit catalog: %v", err)
	}
	out, err := os.Create(path)
	if err != nil {
		return err
	}
	w := zip.NewWriter(out)
	files := []archived{
		{binary, executable, 0755}, {sbom, "sbom.cdx.json", 0644}, {"README.md", "README.md", 0644}, {"LICENSE", "LICENSE", 0644}, {"NOTICE", "NOTICE", 0644}, {"SECURITY.md", "SECURITY.md", 0644},
		{"docs/header.png", "docs/header.png", 0644}, {"docs/argus-demo.svg", "docs/argus-demo.svg", 0644},
		{"docs/usage.md", "docs/usage.md", 0644}, {"docs/detection.md", "docs/detection.md", 0644},
		{"docs/rules.md", "docs/rules.md", 0644},
		{"docs/indicators.md", "docs/indicators.md", 0644}, {artexEvidence, artexEvidence, 0644},
		{exploitCatalog, exploitCatalog, 0644}, {"internal/exploits/kev.csv", "internal/exploits/kev.csv", 0644},
	}
	// Include only the synthetic files used by the offline walkthrough.
	for _, example := range []string{
		"logs/edge.ndjson", "logs/origin.ndjson",
		"rules/export-all.json", "rules/export-large.json",
		"variants/origin-required/export-all.json",
	} {
		name := "docs/design/rule-packs/example/" + example
		files = append(files, archived{name, name, 0644})
	}
	for _, s := range signatures {
		s = filepath.ToSlash(s)
		files = append(files, archived{s, s, 0644})
	}
	files = append(files, archived{"CONTRIBUTING.md", "CONTRIBUTING.md", 0644})
	for _, file := range files {
		h := &zip.FileHeader{Name: file.to, Method: zip.Deflate}
		h.SetMode(file.mode)
		// A fixed ZIP timestamp permits an independent byte-for-byte build.
		h.ModifiedDate = 33
		var entry io.Writer
		entry, err = w.CreateHeader(h)
		if err != nil {
			break
		}
		var data []byte
		data, err = os.ReadFile(file.from)
		if err != nil {
			break
		}
		_, err = entry.Write(data)
		if err != nil {
			break
		}
	}
	if closeErr := w.Close(); err == nil {
		err = closeErr
	}
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	return err
}
