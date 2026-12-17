// Command argus analyzes retained web access logs offline.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/lucidbit/argus-scan/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	signal.Ignore(syscall.SIGPIPE)
	code := cli.Run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
