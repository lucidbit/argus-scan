package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/lucidbit/argus-scan/internal/report"
	"github.com/lucidbit/argus-scan/internal/scan"
)

func checkDestination(path string) error {
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return err
		}
		return errors.New("choose a new directory for the report")
	}
	return nil
}

// Build the complete bundle privately beside its destination. No partial
// directory becomes visible as the requested report on failure. The result
// lists the files that report.json names in provenance.outputs, and
// SHA256SUMS, whose digest covers the whole directory.
func bundle(ctx context.Context, path string, r *scan.Result, share bool) ([]report.Output, report.Output, error) {
	return renderBundle(ctx, path, r, share, "", nil)
}

func renderBundle(ctx context.Context, path string, r *scan.Result, share bool, stage string, outputs []report.Output) ([]report.Output, report.Output, error) {
	if stage == "" {
		var err error
		stage, err = os.MkdirTemp(filepath.Dir(path), ".argus-bundle-*")
		if err != nil {
			return nil, report.Output{}, err
		}
		defer os.RemoveAll(stage)
	}
	write := func(name string, render func(io.Writer) error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		out, err := save(ctx, filepath.Join(stage, name), render)
		outputs = append(outputs, out)
		return err
	}
	// The JSON follows the files it lists. SHA256SUMS covers every file.
	if err := write("report.html", func(w io.Writer) error { return report.HTML(w, r, share) }); err != nil {
		return nil, report.Output{}, err
	}
	tables := []string{"findings", "evidence", "endpoints", "lookups"}
	if share {
		tables = []string{"summary"}
	} else if r.Hunt != nil {
		tables = append(tables, "leads", "rules")
	}
	if r.Timeline != nil {
		tables = append(tables, "timeline")
	}
	for _, name := range tables {
		if err := write(name+".csv", func(w io.Writer) error { return report.CSV(w, r, name) }); err != nil {
			return nil, report.Output{}, err
		}
	}
	listed := slices.Clone(outputs)
	if err := write("report.json", func(w io.Writer) error {
		if share {
			return report.Share(w, r, true)
		}
		return report.BundleJSON(w, r, listed)
	}); err != nil {
		return nil, report.Output{}, err
	}
	// An aggregate report stays free of digests.
	var all report.Output
	if !share {
		if err := write(sumsName, sums(outputs...)); err != nil {
			return nil, report.Output{}, err
		}
		all = outputs[len(outputs)-1]
	}
	if err := ctx.Err(); err != nil {
		return nil, report.Output{}, err
	}
	if err := checkDestination(path); err != nil {
		return nil, report.Output{}, err
	}
	return listed, all, os.Rename(stage, path)
}

func passesSelfTest(r *scan.Result) bool {
	return r.Stats.Requests == 5 && r.Stats.Skipped == 0 && r.Review.Total == 2 &&
		len(r.Review.Rotations) == 1 && r.Review.Rotations[0].Rule == "SHARED-INTENT" &&
		len(r.Review.Rotations[0].Addresses) == 2
}
