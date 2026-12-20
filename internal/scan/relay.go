package scan

import (
	"context"
	"errors"

	"github.com/lucidbit/argus-scan/internal/logs"
)

// relayBatch records, or relayBytes of them, move between the stages at a
// time. A few queued batches keep both stages busy without holding much
// memory, even when records are long.
const (
	relayBatch  = 512
	relayBytes  = 1 << 20
	relayQueued = 8
)

var errRelayStopped = errors.New("relay stopped")

// relay runs produce on its own goroutine and hands its records to consume
// on the caller's, in the order produced. Merging the sorted runs and
// analyzing the records then overlap.
func relay(ctx context.Context, produce func(context.Context, func(logs.Request) error) error, consume func(logs.Request) error) error {
	batches := make(chan []logs.Request, relayQueued)
	stop := make(chan struct{})
	var produced error
	go func() {
		defer close(batches)
		batch := make([]logs.Request, 0, relayBatch)
		size := 0
		send := func() error {
			select {
			case batches <- batch:
				batch, size = make([]logs.Request, 0, relayBatch), 0
				return nil
			case <-stop:
				return errRelayStopped
			}
		}
		produced = produce(ctx, func(r logs.Request) error {
			batch = append(batch, r)
			if size += weight(r); len(batch) == relayBatch || size >= relayBytes {
				return send()
			}
			return nil
		})
		// Hand over what came before an error too, as a direct call would.
		if len(batch) > 0 && !errors.Is(produced, errRelayStopped) {
			if err := send(); produced == nil {
				produced = err
			}
		}
	}()
	var consumed error
	for batch := range batches {
		if consumed != nil {
			continue
		}
		for _, r := range batch {
			if consumed = consume(r); consumed != nil {
				close(stop)
				break
			}
		}
	}
	if consumed != nil {
		return consumed
	}
	return produced
}
