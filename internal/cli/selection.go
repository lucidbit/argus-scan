package cli

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lucidbit/argus-scan/internal/logs"
)

func selectOption(s *logs.Selection, key, value string) error {
	switch key {
	case "--since", "--until":
		t, err := time.Parse(time.DateOnly, value)
		if err != nil {
			t, err = time.Parse(time.RFC3339Nano, value)
		}
		t = t.UTC()
		if err != nil || t.Year() < 1 || t.Year() > 9999 {
			return fmt.Errorf("%s expects a UTC date or RFC3339 timestamp", key)
		}
		if key == "--since" {
			s.Since = &t
		} else {
			s.Until = &t
		}
	case "--app":
		for _, host := range strings.Split(strings.ToLower(value), ",") {
			if host == "" || len(host) > 255 || strings.ContainsAny(host, "|/ \t\n\r") {
				return errors.New("--app expects a comma-separated list of logged hosts")
			}
			if !slices.Contains(s.Apps, host) {
				s.Apps = append(s.Apps, host)
			}
		}
	case "--format":
		switch value {
		case "aws-alb":
			value = "alb"
		case "common", "combined", "iis-w3c", "json", "alb", "nginx-proxy", "cloudfront", "aws-elb", "w3c", "iis-httperr", "haproxy", "pipe", "iso-custom", "zeek", "zeek-json",
			"csv", "tsv", "gcp-http", "azure-front-door", "azure-app-gateway":
		default:
			return errors.New("unknown --format, see argus --help for supported formats")
		}
		s.Format = value
	case "--trusted-proxies":
		for _, part := range strings.Split(value, ",") {
			p, err := netip.ParsePrefix(strings.TrimSpace(part))
			if err != nil || p != p.Masked() || p.Addr().Is4In6() || len(s.Trusted) >= 256 {
				return errors.New("--trusted-proxies expects up to 256 canonical IPv4 or IPv6 CIDRs")
			}
			s.Trusted = append(s.Trusted, p)
		}
	}
	return nil
}

func loadOption[T any](path string, limit int64, read func(io.Reader) (*T, error)) (logs.Input, *T, string, error) {
	info, err := os.Stat(path)
	in := logs.Input{Path: path, Info: info}
	if err != nil {
		return in, nil, "", err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return in, nil, "", fmt.Errorf("%s must be a regular file up to %d bytes", path, limit)
	}
	f, err := os.Open(path)
	if err != nil {
		return in, nil, "", err
	}
	defer f.Close()
	digest := sha256.New()
	input := &io.LimitedReader{R: f, N: limit + 1}
	data, err := read(io.TeeReader(input, digest))
	if input.N == 0 {
		return in, nil, "", fmt.Errorf("%s exceeds %d bytes", path, limit)
	}
	return in, data, fmt.Sprintf("%x", digest.Sum(nil)), err
}

func memoryBudget(value string) (int64, error) {
	unit := int64(1)
	digits := strings.TrimRight(strings.ToLower(value), "bgmi")
	switch strings.ToLower(value[len(digits):]) {
	case "m", "mib", "mb":
		unit = 1 << 20
	case "g", "gib", "gb":
		unit = 1 << 30
	case "", "b":
	default:
		digits = ""
	}
	n, err := strconv.ParseUint(digits, 10, 63)
	if err != nil || n > uint64(1<<40/unit) || int64(n)*unit < 256<<20 {
		return 0, errors.New("--memory-limit expects 256MiB to 1TiB in bytes, MiB or GiB")
	}
	return int64(n) * unit, nil
}
