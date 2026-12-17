package main

import (
	"bytes"
	"context"
	"testing"

	"github.com/lucidbit/argus-scan/internal/logs"
	"github.com/lucidbit/argus-scan/internal/scan"
)

func TestProfiles(t *testing.T) {
	for _, profile := range []string{"distinct", "repeated", "oneip", "findings"} {
		var b bytes.Buffer
		if err := generate(&b, 510, profile); err != nil {
			t.Fatal(err)
		}
		result, err := scan.Run(context.Background(), []logs.Input{{Path: "-"}}, &b, nil)
		if err != nil || result.Stats.Requests != 510 || result.Stats.Skipped != 0 {
			t.Fatal(profile, err)
		}
		if profile == "findings" && (result.Review.Total != 510 || result.Review.Omitted != 10) {
			t.Error("retention")
		}
		if profile == "oneip" && result.Addresses != 1 {
			t.Error("unexpected clients")
		}
	}
}
