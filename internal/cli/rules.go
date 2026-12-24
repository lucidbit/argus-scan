package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lucidbit/argus-scan/internal/hunt"
	"github.com/lucidbit/argus-scan/internal/logs"
	"github.com/lucidbit/argus-scan/internal/report"
	"github.com/lucidbit/argus-scan/internal/safe"
	"github.com/lucidbit/argus-scan/internal/scan"
)

const rulesHelp = `Offline rule packs · pilot
  argus demo --profile hunt -o tour
  argus logs --profile hunt --matches -o review
  argus logs --rules team -o review
  argus logs --pack team.arguspack --trust acme=acme.pub -o review

Create and test local rules
  argus rules init team [--guided]
  argus rules list [SOURCE]               show the built-in checks by default
  argus rules check team [--logs logs]
  argus rules explain team acme/export-all --example 7
  argus rules explain web/trace-response --example 1
  argus rules diff OLD NEW [--logs logs]
  argus rules diff --profile hunt NEW [--logs logs]

Use a directory, one JSON file or a verified .arguspack as a source.
Add --json for structured results. With --logs, comparison reads the
entire selection once. Use --app, --since, --until or --strict as on scans.

Publish offline
  argus rules keygen --out acme
  argus rules sign team --namespace acme --version 4 --key acme.key -o team.arguspack
  argus rules verify team.arguspack --trust acme=acme.pub

Keep private keys outside rule and log directories. Verify the public key
fingerprint independently. Use --pin acme=SHA256 to require exact pack bytes.
Use --min-version acme=4 to reject older signed releases.
No rule files are discovered automatically. Only --guided prompts for input.
`

func loadCatalog(o options) (*hunt.Catalog, error) {
	c := &hunt.Catalog{Profile: o.profile}
	if len(o.packs) > 2 || len(o.trust) > 1 || len(o.pins) > 2 {
		return nil, errors.New("select at most one web and one team pack")
	}
	trust, err := hunt.NewTrust(o.trust, o.pins, o.floors...)
	if err != nil {
		return nil, err
	}
	web := false
	for _, path := range o.packs {
		if err := c.Pack(path, trust); err != nil {
			return nil, err
		}
		if c.Content[len(c.Content)-1].Namespace == "web" {
			web = true
		}
	}
	if web && o.profile != "hunt" {
		return nil, errors.New("select --profile hunt to replace its web pack")
	}
	if !web && o.profile == "hunt" {
		if err := c.Embedded(); err != nil {
			return nil, err
		}
	}
	if o.rules != "" {
		if _, err := c.Local(o.rules, false); err != nil {
			return nil, err
		}
		if o.output != "" && sameDirectory(o.rules, filepath.Dir(filepath.Clean(o.output))) {
			return nil, errors.New("save reports outside the rule directory")
		}
	}
	return c, trust.CheckUsed(c)
}

func sameDirectory(a, b string) bool {
	x, err := os.Stat(a)
	if err != nil {
		return false
	}
	y, err := os.Stat(b)
	return err == nil && os.SameFile(x, y)
}

func finishReview(ctx context.Context, h *hunt.Review, r *scan.Result) error {
	h.Selection = r.Selection
	if err := h.Finish(ctx, r.Stats, r.Correlation.Joined, r.Review.Total, r.Review.RotationTotal, report.Partial(r), r.Review.Limits); err != nil {
		return err
	}
	r.Hunt = h
	return nil
}

var ruleOptions = map[string]string{
	"init": "--guided", "keygen": "--out", "sign": "--namespace --version --key -o --expires",
	"check": "--logs", "list": "", "diff": "--logs", "explain": "--example", "verify": "",
}

func rulesCommandRequested(args []string) bool {
	if len(args) > 0 {
		if _, known := ruleOptions[args[0]]; known || args[0] == "--help" || args[0] == "-h" {
			return true
		}
	}
	_, err := os.Stat("rules")
	return errors.Is(err, os.ErrNotExist)
}

type ruleArgs struct {
	paths []string
	flags map[string]string
	scan  options
}

func parseRuleArgs(cmd string, args []string) (ruleArgs, error) {
	a := ruleArgs{flags: map[string]string{}}
	var scanArgs, logsPaths []string
	opts, ok := ruleOptions[cmd]
	if !ok {
		return a, errors.New("unknown rules command. See argus rules --help")
	}
	publish := cmd == "init" || cmd == "keygen" || cmd == "sign"
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			a.paths = append(a.paths, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") {
			a.paths = append(a.paths, arg)
			continue
		}
		k, v, inline := strings.Cut(arg, "=")
		own := slices.Contains(strings.Fields(opts), k)
		if k == "--guided" && own && !inline {
			a.flags[k] = "yes"
			continue
		}
		if !publish && !inline && (k == "--json" || k == "--strict" || k == "--separate-files") {
			scanArgs = append(scanArgs, k)
			continue
		}
		shared := !publish && valueOption(k) && k != "--rules" && k != "--experimental" && k != "--pack" && k != "--top"
		if !own && !shared || k == "--guided" {
			return a, fmt.Errorf("unexpected option %s. See argus rules --help", k)
		}
		if !inline && i+1 < len(args) {
			i++
			v = args[i]
		}
		if strings.TrimSpace(v) == "" || strings.HasPrefix(v, "--") {
			return a, fmt.Errorf("a value is required for %s", k)
		}
		if k == "--logs" {
			logsPaths = append(logsPaths, v)
			continue
		}
		if !own {
			scanArgs = append(scanArgs, k+"="+v)
			continue
		}
		if a.flags[k] != "" {
			return a, fmt.Errorf("duplicate %s", k)
		}
		a.flags[k] = v
	}
	if publish {
		return a, nil
	}
	if len(logsPaths) == 0 {
		for _, s := range scanArgs {
			k, _, _ := strings.Cut(s, "=")
			if k != "--json" && k != "--profile" && k != "--trust" && k != "--pin" && k != "--min-version" {
				return a, fmt.Errorf("%s requires --logs", k)
			}
		}
	}
	// Reuse the scan parser for all selection and budget flags.
	inputs := logsPaths
	if len(inputs) == 0 {
		inputs = []string{"-"}
	}
	if i := slices.Index(inputs, "-"); i >= 0 && slices.Contains(inputs[i+1:], "-") {
		return a, errors.New("use stdin only once")
	}
	o, err := parse(append(append(scanArgs, "--"), inputs...))
	if err != nil {
		return a, err
	}
	o.paths = logsPaths
	if o.profile != "" && o.profile != "hunt" {
		return a, errors.New("use --profile hunt to inspect the embedded web pack")
	}
	a.scan = o
	return a, nil
}

func runRules(ctx context.Context, args []string, in io.Reader, out, errout io.Writer) (int, error) {
	if len(args) == 0 {
		// Like bare argus, print usage without reporting a successful scan.
		_, err := io.WriteString(out, rulesHelp)
		return 1, err
	}
	if slices.Contains(args, "--help") || slices.Contains(args, "-h") {
		_, err := io.WriteString(out, rulesHelp)
		return 0, err
	}
	code, err := rulesCommand(ctx, args[0], args[1:], in, out, errout)
	if err != nil && slices.Contains(args, "--json") && !slices.Contains(args, "--share") && !errors.Is(err, context.Canceled) {
		var d *hunt.Diagnostic
		if errors.As(err, &d) {
			return 1, json.NewEncoder(out).Encode(struct {
				OK bool `json:"ok"`
				*hunt.Diagnostic
			}{false, d})
		}
		return 1, json.NewEncoder(out).Encode(map[string]any{"ok": false, "code": "rules_error", "message": safe.Text(err.Error())})
	}
	var d *hunt.Diagnostic
	if errors.As(err, &d) && len(d.Steps) > 0 && !slices.Contains(args, "--share") {
		fmt.Fprintln(errout, "argus:", safe.Text(d.Error()))
		return 1, writeSteps(errout, d.Steps)
	}
	return code, err
}

func writeSteps(w io.Writer, steps []hunt.Step) error {
	var b strings.Builder
	for _, s := range steps {
		fmt.Fprintf(&b, "  %-9s  %s %s\n", s.Result, s.Field, s.Description)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func rulesCommand(ctx context.Context, cmd string, args []string, in io.Reader, out, errout io.Writer) (int, error) {
	a, err := parseRuleArgs(cmd, args)
	if err != nil {
		return 1, err
	}
	flags, paths, o := a.flags, a.paths, a.scan
	if err := ctx.Err(); err != nil {
		return 1, err
	}
	switch cmd {
	case "init":
		if len(paths) != 1 {
			return 1, errors.New("use argus rules init NEW_DIRECTORY [--guided]")
		}
		return 0, initRules(ctx, paths[0], flags["--guided"] != "", in, out, errout)
	case "keygen":
		if len(paths) != 0 || flags["--out"] == "" {
			return 1, errors.New("use argus rules keygen --out NAME")
		}
		return 0, generateKeys(flags["--out"], out)
	case "sign":
		version, err := strconv.Atoi(flags["--version"])
		path := flags["-o"]
		if len(paths) != 1 || err != nil || flags["--key"] == "" || !strings.HasSuffix(path, ".arguspack") {
			return 1, errors.New("use argus rules sign DIR --namespace TEAM --version N --key TEAM.key -o FILE.arguspack")
		}
		if sameDirectory(paths[0], filepath.Dir(path)) {
			return 1, errors.New("publish outside the draft directory")
		}
		var expires *time.Time
		if stamp := flags["--expires"]; stamp != "" {
			t, err := time.Parse(time.RFC3339, stamp)
			if err != nil {
				return 1, errors.New("--expires requires an RFC3339 timestamp")
			}
			expires = &t
		}
		data, err := hunt.Sign(paths[0], flags["--namespace"], version, flags["--key"], expires)
		if err != nil {
			return 1, err
		}
		if err := hunt.Publish(path, data); err != nil {
			return 1, err
		}
		_, err = fmt.Fprintf(out, "Signed %s · SHA-256 %x\n", safe.Text(path), sha256.Sum256(data))
		return 0, err
	}
	trust, err := hunt.NewTrust(o.trust, o.pins, o.floors...)
	if err != nil {
		return 1, err
	}
	var id string
	if cmd == "explain" && len(paths) > 0 {
		id = paths[len(paths)-1]
		paths = paths[:len(paths)-1]
	}
	if len(paths) == 0 && (cmd == "list" || cmd == "explain" && strings.HasPrefix(id, "web/")) {
		o.profile = "hunt"
	}
	if cmd == "verify" && (o.profile != "" || len(paths) != 1 || !strings.HasSuffix(paths[0], ".arguspack")) {
		return 1, errors.New("verify expects a .arguspack file")
	}
	var sets []*hunt.Catalog
	if o.profile == "hunt" {
		c := &hunt.Catalog{Profile: "hunt"}
		if err := c.Embedded(); err != nil {
			return 1, err
		}
		sets = append(sets, c)
	}
	want := 1
	if cmd == "diff" {
		want = 2
	}
	if len(paths)+len(sets) != want {
		if cmd == "diff" {
			return 1, errors.New("use argus rules diff OLD NEW [--logs PATH]")
		}
		if cmd == "explain" {
			return 1, errors.New("use argus rules explain SOURCE TEAM/RULE [--example N] or argus rules explain web/trace-response")
		}
		return 1, fmt.Errorf("use argus rules %s DIR or argus rules %s --profile hunt", cmd, cmd)
	}
	for _, path := range paths {
		c := &hunt.Catalog{}
		if strings.HasSuffix(path, ".arguspack") {
			err = c.Pack(path, trust)
		} else {
			_, err = c.Local(path, true)
		}
		if err != nil {
			return 1, err
		}
		sets = append(sets, c)
	}
	if err := trust.CheckUsed(sets...); err != nil {
		return 1, err
	}
	h, err := hunt.New(ctx, sets[len(sets)-1], report.Version, nil, o.separate)
	if err != nil {
		return 1, err
	}
	defer h.Close()
	if cmd == "list" && !o.json {
		return 0, report.RuleList(out, h)
	}
	if cmd == "explain" {
		n := 1
		if v := flags["--example"]; v != "" {
			n, err = strconv.Atoi(v)
		}
		rule := h.Lookup(id)
		if rule == nil {
			ids := make([]string, 0, 3)
			for _, r := range h.Active.Rules[:min(len(h.Active.Rules), 3)] {
				ids = append(ids, r.ID)
			}
			hint := "Choose a rule ID from this source, such as " + strings.Join(ids, ", ")
			if len(h.Active.Rules) > len(ids) {
				hint += ". Use argus rules list with the same source for all IDs"
			}
			return 1, errors.New(hint)
		}
		if err != nil || n < 1 || n > len(rule.Examples) {
			return 1, fmt.Errorf("--example expects a number from 1 to %d for %s", len(rule.Examples), rule.ID)
		}
		verdict, steps, err := rule.Explain(n)
		if err != nil {
			return 1, err
		}
		if o.json {
			return 0, json.NewEncoder(out).Encode(map[string]any{"id": id, "example": n, "result": verdict, "steps": steps})
		}
		if _, err = fmt.Fprintf(out, "%s · %s\nExample %d of %d · %s\n", id, rule.Title, n, len(rule.Examples), verdict); err != nil {
			return 1, err
		}
		if err := writeSteps(out, steps); err != nil {
			return 1, err
		}
		switch verdict {
		case "match":
			_, err = fmt.Fprintf(out, "\nOrdinary use · %s\nLimits · %s\nNext check · %s\n", rule.Expected, rule.Limit, rule.Next)
		case "unknown":
			_, err = fmt.Fprintln(out, "\nThe available fields cannot decide this example. Check the unknown comparisons above.")
		case "miss":
			_, err = fmt.Fprintln(out, "\nThe recorded fields rule out a match for this example.")
		}
		return 0, err
	}
	if cmd == "diff" {
		if len(paths) == 2 && strings.HasSuffix(paths[0], ".json") && strings.HasSuffix(paths[1], ".json") && sets[0].Rules[0].ID != sets[1].Rules[0].ID {
			return 1, errors.New("single-file comparisons need the same rule ID")
		}
		if err := h.Compare(sets[0]); err != nil {
			return 1, err
		}
	}
	var stats *logs.Stats
	if len(o.paths) > 0 {
		var aux []logs.Input
		for _, c := range sets {
			aux = append(aux, c.Inputs...)
		}
		config, files, _, err := prepareInputs(o, aux)
		if err != nil {
			return 1, err
		}
		defer limitMemory(o.selection.Memory)()
		config.OnRequest = h.Observe
		r, err := scan.WithOptions(ctx, files, in, nil, config)
		if err != nil {
			return 1, err
		}
		defer r.Close()
		stats = &r.Stats
		if err := finishReview(ctx, h, r); err != nil {
			return 1, err
		}
	}
	if err := report.RuleCheck(out, h, stats, o.json); err != nil {
		return 1, err
	}
	if o.strict && h.Partial {
		return 3, nil
	}
	return 0, nil
}

func generateKeys(name string, out io.Writer) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	for _, p := range []string{name + ".pub", name + ".key"} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			return errors.New("choose an unused key name")
		}
	}
	if err := hunt.Publish(name+".key", hunt.KeyText("argus-private-v1", priv.Seed())); err != nil {
		return err
	}
	if err := hunt.Publish(name+".pub", hunt.KeyText("argus-public-v1", pub)); err != nil {
		return fmt.Errorf("private key created but public key write failed: %w", err)
	}
	_, err = fmt.Fprintf(out, "Keep %s.key private. Verify %s.pub independently.\nFingerprint (SHA-256) %x\n", safe.Text(name), safe.Text(name), sha256.Sum256(pub))
	return err
}
