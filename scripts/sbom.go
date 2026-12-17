package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"runtime/debug"

	"github.com/lucidbit/argus-scan/internal/report"
)

// Assemble the inventory from the actual executable. No network lookup
// or mutable build timestamp is needed to reproduce this manifest.
func inventory(file, binary string, info *debug.BuildInfo) error {
	raw, err := os.ReadFile(binary)
	if err != nil {
		return err
	}
	dataFile, err := os.ReadFile("internal/triage/dated.txt")
	if err != nil {
		return err
	}
	modules := []map[string]string{
		{"type": "framework", "name": "Go standard library and runtime", "version": info.GoVersion},
	}
	for _, m := range info.Deps {
		if m.Replace != nil {
			m = m.Replace
		}
		modules = append(modules, map[string]string{"type": "library", "name": m.Path, "version": m.Version})
	}
	props := []map[string]string{
		{"name": "argus:indicators:source", "value": "IRTEX 0.2.0-alpha, historical exact IP subset"},
		{"name": "argus:indicators:sha256", "value": fmt.Sprintf("%x", sha256.Sum256(dataFile))},
	}
	for _, s := range info.Settings {
		switch s.Key {
		case "GOOS", "GOARCH", "CGO_ENABLED", "vcs.revision", "vcs.modified":
			props = append(props, map[string]string{"name": s.Key, "value": s.Value})
		}
	}
	application := map[string]any{
		"type": "application", "name": info.Main.Path, "version": report.Version,
		"hashes":     []map[string]string{{"alg": "SHA-256", "content": fmt.Sprintf("%x", sha256.Sum256(raw))}},
		"properties": props,
	}
	bom := map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
		"metadata":   map[string]any{"component": application},
		"components": modules,
	}
	data, err := json.MarshalIndent(bom, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(file, append(data, '\n'), 0644)
}
