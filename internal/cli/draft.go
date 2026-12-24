package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/lucidbit/argus-scan/internal/hunt"
	"github.com/lucidbit/argus-scan/internal/logs"
	"github.com/lucidbit/argus-scan/internal/safe"
)

func initRules(ctx context.Context, dir string, guided bool, in io.Reader, out, errout io.Writer) error {
	if _, err := os.Lstat(dir); err == nil {
		return errors.New("choose a new directory for the draft rules")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	data, name := hunt.Starter, "export-all.json"
	if guided {
		f, ok := in.(*os.File)
		if !ok || !terminal(f) || !terminal(errout) {
			return errors.New("--guided requires a terminal. Omit it to create an editable starter")
		}
		var err error
		name, data, err = guidedDraft(ctx, in, errout)
		if err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	p := filepath.Join(dir, name)
	if err := hunt.Publish(p, data); err != nil {
		os.Remove(dir)
		return err
	}
	_, err := fmt.Fprintf(out, "Created %s · unsigned draft\nEdit the rule and its examples, then run argus rules check %q --logs LOGS\n", safe.Text(p), safe.Text(dir))
	return err
}

func guidedDraft(ctx context.Context, in io.Reader, out io.Writer) (string, []byte, error) {
	reader := logs.StdinReader(ctx, in)
	defer reader.Close()
	sc := bufio.NewScanner(reader)
	fmt.Fprintln(out, "Use synthetic values only. Leave out credentials, headers and real query strings.")
	var inputErr error
	read := func(label string, optional bool, validate func(string) error) string {
		for inputErr == nil {
			if inputErr = ctx.Err(); inputErr != nil {
				break
			}
			if _, inputErr = fmt.Fprint(out, label+"  "); inputErr != nil {
				break
			}
			if !sc.Scan() {
				if inputErr = ctx.Err(); inputErr != nil {
					break
				}
				inputErr = sc.Err()
				if inputErr == nil {
					inputErr = errors.New("dialogue stopped before confirmation")
				}
				break
			}
			s := strings.TrimSpace(sc.Text())
			switch {
			case s == "" && optional:
				return ""
			case s == "":
				fmt.Fprintln(out, "Enter a value for this field.")
			case len(s) > 512 || safe.Text(s) != s:
				fmt.Fprintln(out, "Use short plain text without secrets.")
			default:
				if validate != nil {
					if err := validate(s); err != nil {
						fmt.Fprintln(out, err)
						continue
					}
				}
				return s
			}
		}
		return ""
	}
	ask := func(label string) string { return read(label, false, nil) }
	var name string
	id := read("Rule ID (team/name)", false, func(s string) error {
		var err error
		name, err = hunt.DraftName(s)
		return err
	})
	m := hunt.Metadata{Revision: 1, ID: id, Title: ask("Title"), Author: ask("Author or team"), Source: ask("Source or ticket")}
	host := strings.ToLower(read("Application host", false, func(s string) error {
		if len(s) > 255 || strings.ContainsAny(s, "/@?# |*") {
			return errors.New("enter just the hostname, such as reports.example.test")
		}
		return nil
	}))
	method := strings.ToUpper(read("HTTP method", false, func(s string) error {
		if !logs.ValidMethod(s) {
			return errors.New("enter a method such as GET or POST")
		}
		return nil
	}))
	path := read("Exact path without query", false, func(s string) error {
		if !strings.HasPrefix(s, "/") || strings.ContainsAny(s, "?# ") {
			return errors.New("use a path such as /reports without a query or fragment")
		}
		return nil
	})
	param := read("Optional parameter name (Enter to skip)", true, func(s string) error {
		test := "?" + s + "=test"
		if len(s) > 128 || strings.ContainsAny(s, "&=%+ ?#") || safe.Redact(test) != test {
			return errors.New("use a non-secret name such as format, or press Enter to skip")
		}
		return nil
	})
	var val string
	if param != "" {
		val = read("Synthetic exact value", false, func(s string) error {
			if strings.Trim(s, "*?") == "" {
				return errors.New("use an exact example value without wildcards")
			}
			return nil
		})
	}
	m.Expected = ask("What ordinary activity could explain this?")
	m.Next = ask("What should a responder verify?")
	m.Limit = "A matching request cannot establish the user's identity or the response contents."
	if inputErr != nil {
		return "", nil, inputErr
	}
	all := []any{map[string]string{"host": host}, map[string]string{"method": method}, map[string]string{"path": path}}
	sample := hunt.Sample{Host: host, Method: method, Path: path}
	if param != "" {
		q := url.QueryEscape(param) + "=" + strings.ReplaceAll(url.QueryEscape(val), "+", "%20")
		if safe.Redact("?"+q) != "?"+q {
			return "", nil, errors.New("choose a simple non-secret parameter")
		}
		sample.Query = &q
		all = append(all, map[string]any{"parameter": map[string]string{"name": param, "equals": val}})
	}
	different, absent := sample, sample
	different.Path += "-other"
	absent.Host = ""
	when, err := json.Marshal(map[string]any{"all": all})
	if err != nil {
		return "", nil, err
	}
	spec := hunt.Spec{Schema: hunt.Schema, Metadata: m, When: when, Examples: []hunt.Example{
		{Expect: "match", Request: sample}, {Expect: "miss", Request: different}, {Expect: "unknown", Request: absent},
	}}
	if param != "" {
		absent = sample
		absent.Query = nil
		spec.Examples = append(spec.Examples, hunt.Example{Expect: "unknown", Request: absent})
	}
	data, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return "", nil, err
	}
	data = append(data, '\n')
	if err := hunt.ValidateDraft(data); err != nil {
		return "", nil, err
	}
	fmt.Fprintf(out, "\n%s · %s\nReview %s %s on %s", m.ID, m.Title, method, path, host)
	if param != "" {
		fmt.Fprintf(out, " with exactly one %s equal to %q", param, val)
	}
	fmt.Fprintf(out, ".\nExpected use · %s\nNext · %s\n", m.Expected, m.Next)
	answer := strings.ToLower(read("Save this draft? [y/N]", true, func(s string) error {
		switch strings.ToLower(s) {
		case "yes", "y", "no", "n":
			return nil
		default:
			return errors.New("Enter y to save or n to cancel.")
		}
	}))
	if inputErr != nil {
		return "", nil, inputErr
	}
	if answer != "y" && answer != "yes" {
		return "", nil, errors.New("cancelled. No files created")
	}
	return name, data, nil
}
