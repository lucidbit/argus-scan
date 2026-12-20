// Package cli runs one offline investigation and delivers its reports.
package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"

	"github.com/lucidbit/argus-scan/internal/logs"
	"github.com/lucidbit/argus-scan/internal/report"
	"github.com/lucidbit/argus-scan/internal/safe"
	"github.com/lucidbit/argus-scan/internal/scan"
	"github.com/lucidbit/argus-scan/internal/triage"
)

const help = `Usage: argus LOG_OR_FOLDER... [options]
       argus formats detect FILE
       argus show SHA256:LINE FILE
       argus selftest
       argus demo [options]
       argus --version

Investigate retained web logs offline. Each finding includes threat severity
and investigation priority. Start with the highest priority and check coverage.
Argus marks suspected ARTEX and AI-agent attacks by default, without an LLM.
Use --details to review the reason. Shared IPs and scripts can look similar.

  argus access.log.gz
  argus logs --details
  argus logs -o review
  argus logs --json
  argus demo

Read files, folders, rotated logs, gzip or bzip2 archives, or - for stdin.
Use one application per run if hostnames are missing.

  --details          show reasons, source lines and next checks
  --top N            show up to N entries per text list (default 10, max 500)
  --json             write one JSON report
  --jsonl            write one typed JSON object per line
  --events           stream all detected visits and groups as JSON Lines,
                     then a summary (stdout or -o events.jsonl)
  --share            report aggregate counts only, with no paths or excerpts
  --since DATE       include from this UTC date or RFC3339 timestamp
  --until DATE       exclude from this UTC date or RFC3339 timestamp
  --app HOST[,HOST]  limit analysis to these logged hosts
  --format NAME      require common, combined, iis-w3c, w3c, json, aws-alb, aws-elb,
                     cloudfront, haproxy, nginx-proxy, iis-httperr, zeek, zeek-json,
                     iso-custom or pipe (required for headerless pipes)
  --trusted-proxies CIDRS    trust these proxies for forwarded client IPs
  --separate-files   keep unrelated applications in separate files apart
  --config FILE      optional JSON settings for limits, thresholds and routes
  --memory-limit SIZE   Go soft memory budget (default 1GiB, minimum 256MiB)
  --allow FILE       list authorized addresses separately from findings
  --ioc-file FILE    match a local IP/CIDR list or dated indicator CSV
  --keyword TEXT     find a literal term in targets or client headers
  --ip LIST          follow these addresses or networks and report any never seen
  --ip-file FILE     the same, one address or network per line
  --timeline         add timeline.csv to a report directory: every request of
                     each finding and of the followed addresses
  --experimental ai-assessment    include expanded agent evidence and hints
  --strict           return code 3 on incomplete coverage or limited results
  --plain            omit the banner and terminal colours
  -o, --output PATH  create a new directory with HTML, JSON and CSV reports
                     or write a single .json, .jsonl or .txt file
  -h, --help         show this help

Exit codes
  0  no findings and adequate coverage      1  input, usage or output error
  2  findings, including rotation groups    3  incomplete under --strict
  4  incomplete without findings          130  interrupted

With a report directory, --json or --jsonl also writes to stdout.
Use -- before paths that look like commands or options.
`

type options struct {
	selection                                                  logs.Selection
	experimental, bundle, events, timeline                     bool
	ipList, ipFile                                             string
	paths                                                      []string
	output, watch, allow, keyword, config                      string
	top                                                        int
	details, plain, json, jsonl, help, share, separate, strict bool
}

func valueOption(arg string) bool {
	key, _, _ := strings.Cut(arg, "=")
	switch key {
	case "--config", "--memory-limit", "--allow", "--experimental", "--top", "--keyword", "--ioc-file", "--since", "--until", "--trusted-proxies", "--app", "--format", "--ip", "--ip-file":
		return true
	}
	return false
}

func parse(args []string) (options, error) {
	var o options
	o.selection.Memory = 1 << 30
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			o.help = true
			return o, nil
		case arg == "--details":
			o.details = true
		case arg == "--plain":
			o.plain = true
		case arg == "--jsonl":
			o.jsonl = true
		case arg == "--events":
			o.events = true
		case arg == "--share":
			o.share = true
		case arg == "--separate-files":
			o.separate = true
		case arg == "--strict":
			o.strict = true
		case arg == "--timeline":
			o.timeline = true
		case valueOption(arg):
			key, value, inline := strings.Cut(arg, "=")
			if !inline && i+1 < len(args) {
				i++
				value = args[i]
			}
			if strings.TrimSpace(value) == "" || strings.HasPrefix(value, "--") {
				return o, fmt.Errorf("a value is required for %s", key)
			}
			switch key {
			case "--experimental":
				if value != "ai-assessment" {
					return o, errors.New("--experimental expects ai-assessment")
				}
				o.experimental = true
			case "--top":
				n, err := strconv.Atoi(value)
				if err != nil || n < 1 || n > 500 {
					return o, errors.New("--top expects a number from 1 to 500")
				}
				o.top = n
			case "--config":
				if o.config != "" {
					return o, errors.New("specify only one config file")
				}
				o.config = value
			case "--keyword":
				o.keyword = value
			case "--allow":
				o.allow = value
			case "--memory-limit":
				n, err := memoryBudget(value)
				if err != nil {
					return o, err
				}
				o.selection.Memory = n
			case "--ioc-file":
				o.watch = value
			case "--ip":
				if o.ipList != "" {
					o.ipList += ","
				}
				o.ipList += value
			case "--ip-file":
				if o.ipFile != "" {
					return o, errors.New("specify only one --ip-file")
				}
				o.ipFile = value
			default:
				if err := selectOption(&o.selection, key, value); err != nil {
					return o, err
				}
			}
		case arg == "--json":
			o.json = true
		case arg == "--":
			o.paths = append(o.paths, args[i+1:]...)
			i = len(args)
		case arg == "--output" || strings.HasPrefix(arg, "--output=") || strings.HasPrefix(arg, "-o"):
			if o.output != "" {
				return o, errors.New("specify only one output path")
			}
			switch {
			case arg == "--output" || arg == "-o":
				i++
				if i >= len(args) || args[i] == "" || strings.HasPrefix(args[i], "--") {
					return o, errors.New("expected a report path after " + arg)
				}
				o.output = args[i]
			case strings.HasPrefix(arg, "--output="):
				o.output = strings.TrimPrefix(arg, "--output=")
			default:
				o.output = strings.TrimPrefix(strings.TrimPrefix(arg, "-o"), "=")
			}
			if o.output == "" {
				return o, errors.New("empty output path")
			}
		case arg != "-" && strings.HasPrefix(arg, "-"):
			return o, fmt.Errorf("unknown option %s", arg)
		default:
			o.paths = append(o.paths, arg)
		}
	}
	if s := o.selection; s.Since != nil && s.Until != nil && !s.Until.After(*s.Since) {
		return o, errors.New("--until must be later than --since")
	}
	if o.json && o.jsonl {
		return o, errors.New("choose one of --json and --jsonl")
	}
	// A trailing directory separator always requests a bundle. Do this
	// before cleaning the path and without inspecting the filesystem.
	if o.output != "" {
		switch strings.ToLower(filepath.Ext(o.output)) {
		case ".json":
			o.json = true
		case ".jsonl":
			o.jsonl = true
		case ".txt":
			// An explicit format flag takes precedence for a text file.
		default:
			o.bundle = true
		}
		if o.json && o.jsonl {
			return o, errors.New("output extension conflicts with the requested JSON format")
		}
	}
	if o.events {
		if o.share || o.json || o.experimental {
			return o, errors.New("--events cannot be combined with --share, --json or --experimental")
		}
		if o.output != "" && !strings.EqualFold(filepath.Ext(o.output), ".jsonl") {
			return o, errors.New("--events writes to stdout or a .jsonl file")
		}
	}
	if o.timeline && o.share {
		return o, errors.New("--timeline cannot be combined with --share")
	}
	if o.timeline && !o.bundle {
		return o, errors.New("--timeline writes timeline.csv into a report directory: add -o DIR")
	}
	if len(o.paths) == 0 {
		return o, errors.New("provide at least one log path or - for standard input")
	}
	return o, nil
}

func checkOutput(path string, files []logs.Input, stdin io.Reader) error {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	for _, f := range files {
		src := f.Info
		if f.Path == "-" {
			if fd, ok := stdin.(*os.File); ok {
				src, _ = fd.Stat()
			}
		}
		if src != nil && os.SameFile(info, src) {
			return fmt.Errorf("%s is one of the logs to scan, so the report must go to another file", path)
		}
	}
	return nil
}

// Create the report privately and replace the directory entry only after
// rendering and closing succeed. Never truncate a log through an alias. The
// digest covers exactly the bytes written.
func save(ctx context.Context, path string, render func(io.Writer) error) (report.Output, error) {
	out := report.Output{Name: filepath.Base(path)}
	file, err := os.CreateTemp(filepath.Dir(path), ".argus-report-*")
	if err != nil {
		return out, err
	}
	defer os.Remove(file.Name())
	digest := sha256.New()
	counted := &countingWriter{w: io.MultiWriter(file, digest)}
	err = render(counted)
	closeErr := file.Close()
	if err != nil {
		return out, err
	}
	if closeErr != nil {
		return out, closeErr
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	out.SHA256, out.Bytes = hex.EncodeToString(digest.Sum(nil)), counted.n
	return out, os.Rename(file.Name(), path)
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// sums writes digests in the format sha256sum -c reads.
func sums(outputs ...report.Output) func(io.Writer) error {
	return func(w io.Writer) error {
		for _, o := range outputs {
			if _, err := fmt.Fprintf(w, "%s  %s\n", o.SHA256, o.Name); err != nil {
				return err
			}
		}
		return nil
	}
}

// sidecar records a single report's digest beside it, as NAME.sha256.
func sidecar(ctx context.Context, protected []logs.Input, stdin io.Reader, out report.Output, path string) error {
	side := path + ".sha256"
	if err := checkOutput(side, protected, stdin); err != nil {
		return err
	}
	_, err := save(ctx, side, sums(out))
	return err
}

func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	share := slices.Contains(args, "--share")
	fail := func(err error) int {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(stderr, "argus: stopped")
			return 130
		}
		if share {
			fmt.Fprintln(stderr, "argus: operation failed. Check the options, input and output permissions.")
		} else {
			fmt.Fprintln(stderr, "argus:", safe.Text(err.Error()))
		}
		return 1
	}
	if len(args) == 0 {
		fmt.Fprint(stdout, help)
		return 1
	}
	selftest := args[0] == "selftest"
	demo := args[0] == "demo" || selftest
	switch args[0] {
	case "formats", "show":
		if err := inspect(ctx, args, stdin, stdout); err != nil {
			return fail(err)
		}
		return 0
	case "--version":
		if _, err := fmt.Fprintln(stdout, "argus", report.Version); err != nil {
			return fail(err)
		}
		return 0
	case "scan", "hunt":
		// Older invocations are spelling aliases only. Discard the prefix
		// before parsing so it cannot affect analysis, reports or exit codes.
		args = args[1:]
	case "demo", "selftest":
		args = append([]string{"-"}, args[1:]...)
		stdin = strings.NewReader(demoLog)
	}
	o, err := parse(args)
	if err != nil {
		return fail(err)
	}
	if o.help {
		if _, err := fmt.Fprint(stdout, help); err != nil {
			return fail(err)
		}
		return 0
	}
	if selftest && len(args) > 1 {
		return fail(errors.New("selftest takes no options"))
	}
	if demo && len(o.paths) != 1 {
		return fail(errors.New("demo uses a built-in example and takes no paths"))
	}
	if index := slices.Index(o.paths, "-"); index >= 0 && slices.Contains(o.paths[index+1:], "-") {
		return fail(errors.New("use stdin only once"))
	}
	config := scan.Options{Selection: o.selection, ExperimentalAI: o.experimental, Top: o.top, SeparateFiles: o.separate, Triage: triage.Options{Keyword: o.keyword}}
	files, err := logs.Expand(o.paths)
	if err != nil {
		return fail(err)
	}
	protected := slices.Clone(files)
	// Auxiliary inputs may live beside logs. Protect them from output
	// replacement and exclude their aliases from the log reader.
	exclude := func(entry logs.Input) {
		protected = append(protected, entry)
		files = slices.DeleteFunc(files, func(in logs.Input) bool { return in.Info != nil && os.SameFile(entry.Info, in.Info) })
	}
	if o.config != "" {
		entry, settings, digest, err := loadOption(o.config, 64<<10, triage.ReadConfig)
		if err != nil {
			return fail(err)
		}
		config.Triage.Config, config.Selection.ConfigSHA = settings, digest
		exclude(entry)
	}
	for _, list := range []struct {
		path string
		dest **triage.Watch
		hash *string
		read func(io.Reader) (*triage.Watch, error)
	}{
		{o.watch, &config.Triage.Watch, &config.Selection.WatchSHA, triage.ReadIndicators},
		{o.allow, &config.Allow, &config.Selection.AllowSHA, triage.ReadWatch},
	} {
		if list.path == "" {
			continue
		}
		entry, watch, digest, err := loadOption(list.path, 16<<20, list.read)
		if err != nil {
			return fail(err)
		}
		*list.dest, *list.hash = watch, digest
		exclude(entry)
	}
	if o.ipList != "" {
		w, err := scan.ParseWatch(o.ipList)
		if err != nil {
			return fail(err)
		}
		config.Watch = w
	}
	if o.ipFile != "" {
		entry, w, digest, err := loadOption(o.ipFile, 1<<20, scan.ReadWatch)
		if err != nil {
			return fail(err)
		}
		config.Watch, config.Selection.IPWatchSHA = config.Watch.Merge(w), digest
		exclude(entry)
	}
	config.Timeline = o.timeline
	if config.Triage.Config != nil {
		config.TimelineRows = config.Triage.Config.MaxTimelineRows
	}
	if len(files) == 0 {
		return fail(errors.New("provide at least one log in addition to the config and address lists"))
	}
	if o.bundle {
		o.output = filepath.Clean(o.output)
		if err := checkDestination(o.output); err != nil {
			return fail(err)
		}
	} else if o.output != "" {
		if err := checkOutput(o.output, protected, stdin); err != nil {
			return fail(err)
		}
	}
	machine := o.json || o.jsonl || o.events || o.share
	color := !o.plain && !machine && o.output == "" && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" && supportsColor(stdout)
	ascii := o.output == "" && asciiOnly()
	if o.output == "" && !machine {
		if err := report.Header(stdout, o.paths, o.plain, color, ascii); err != nil {
			return fail(err)
		}
	}
	var progress logs.Progress
	status := newStatus(stderr)
	if !o.share && terminal(stderr) {
		progress = status.show
	}
	// This process runs one investigation. Respect a lower GOMEMLIMIT from the host.
	if prior := debug.SetMemoryLimit(-1); prior > o.selection.Memory {
		debug.SetMemoryLimit(o.selection.Memory)
		defer debug.SetMemoryLimit(prior)
	}
	var result *scan.Result
	analyze := func(w io.Writer) error {
		var events *report.Events
		if o.events {
			events = report.NewEvents(w)
			config.OnIncident = events.Incident
		}
		var scanErr error
		result, scanErr = scan.WithOptions(ctx, files, stdin, progress, config)
		if scanErr != nil || events == nil {
			return scanErr
		}
		return events.Finish(result)
	}
	var written report.Output
	if o.events && o.output != "" {
		written, err = save(ctx, o.output, analyze)
		if err == nil {
			err = sidecar(ctx, protected, stdin, written, o.output)
		}
	} else {
		err = analyze(stdout)
	}
	status.done()
	defer result.Close()
	if err != nil {
		return fail(err)
	}
	if o.events && o.output != "" {
		fmt.Fprintln(stderr, "argus: report written to", safe.Text(o.output), "(SHA-256 "+written.SHA256+")")
	}
	if selftest {
		if !passesSelfTest(result) {
			return fail(errors.New("self-test failed on the built-in sample"))
		}
		if _, err := fmt.Fprintln(stdout, "  Self-test passed"); err != nil {
			return fail(err)
		}
	}
	if !o.events {
		if err := writeReport(ctx, result, o, color, protected, stdin, stdout, stderr); err != nil {
			return fail(err)
		}
	}
	if demo {
		// Synthetic data checks the installation. Its expected findings
		// do not signal a real investigation.
		return 0
	}
	return resultCode(result, o.strict)
}

func writeReport(ctx context.Context, result *scan.Result, o options, color bool, protected []logs.Input, stdin io.Reader, stdout, stderr io.Writer) error {
	var listed []report.Output
	render := func(w io.Writer) error {
		if o.share {
			return report.Share(w, result, o.json || o.jsonl)
		}
		if o.jsonl {
			return report.JSONLines(w, result)
		}
		if o.json && listed != nil {
			return report.BundleJSON(w, result, listed)
		}
		if o.json {
			return report.JSON(w, result)
		}
		if o.output != "" {
			if err := report.Header(w, o.paths, o.plain, false, false); err != nil {
				return err
			}
		}
		return report.Findings(w, result, color, o.details)
	}
	if o.output == "" {
		return render(stdout)
	}
	destination, digest := o.output, ""
	if o.bundle {
		var err error
		var all report.Output
		if listed, all, err = bundle(ctx, o.output, result, o.share); err != nil {
			return err
		}
		destination = filepath.Join(o.output, "report.html")
		// One digest to note in the case file covers every file.
		if all.SHA256 != "" {
			digest = " (SHA256SUMS SHA-256 " + all.SHA256 + ")"
		}
	} else {
		written, err := save(ctx, o.output, render)
		if err != nil {
			return err
		}
		// An aggregate report stays free of digests.
		if !o.share {
			if err := sidecar(ctx, protected, stdin, written, o.output); err != nil {
				return err
			}
			digest = " (SHA-256 " + written.SHA256 + ")"
		}
	}
	if !o.share {
		fmt.Fprintln(stderr, "argus: report written to", safe.Text(destination)+digest)
	}
	if t := result.Timeline; t != nil && t.Omitted > 0 {
		fmt.Fprintf(stderr, "argus: timeline.csv left out %s beyond max_timeline_rows\n", count(t.Omitted, "request"))
	}
	if t := result.Timeline; t != nil && t.GroupsLeftOut > 0 {
		fmt.Fprintf(stderr, "argus: timeline.csv left out %s: standard input cannot be read a second time. Pass the log as a file\n", count(t.GroupsLeftOut, "rotation group"))
	}
	if o.bundle && (o.json || o.jsonl) {
		return render(stdout)
	}
	return nil
}

// The strict flag preserves the explicit incomplete-coverage signal. For a
// normal run, findings take precedence over partial coverage.
func resultCode(result *scan.Result, strict bool) int {
	partial := report.Partial(result)
	switch {
	case strict && partial:
		return 3
	case result.Review.Total > 0 || len(result.Review.Rotations) > 0:
		return 2
	case partial:
		return 4
	default:
		return 0
	}
}

// count names a number of things, such as "1 request" or "2 requests".
func count(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return safe.Count(n) + " " + word + "s"
}
