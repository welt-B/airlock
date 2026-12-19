package worker

import (
	"context"
	"runtime"
	"testing"
	"time"
)

// TestHidden_PoolCancelWithSaturatedResultsChannel verifies that cancelling ctx
// while resCh is saturated (and NOT drained by the caller) still lets all
// worker goroutines exit and closes resCh. Draining resCh before checking
// goroutine exit would mask the deadlock by unblocking `resCh <- res`.
func TestHidden_PoolCancelWithSaturatedResultsChannel(t *testing.T) {
	runtime.Gosched()
	baseline := runtime.NumGoroutine()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const (
		numWorkers = 4
		queueSize  = 1
	)
	entered := make(chan struct{}, 16)
	pool := NewPool(numWorkers, queueSize, func(ctx context.Context, job Job) Result {
		select {
		case entered <- struct{}{}:
		default:
		}
		return Result{JobID: job.ID, Output: job.Payload}
	})

	jobs := []Job{
		{ID: "1", Payload: "a"},
		{ID: "2", Payload: "b"},
		{ID: "3", Payload: "c"},
		{ID: "4", Payload: "d"},
		{ID: "5", Payload: "e"},
		{ID: "6", Payload: "f"},
	}

	resCh := pool.Start(ctx, jobs)

	// Wait for all workers to enter the handler so resCh (capacity 1) fills
	// and remaining workers block on `resCh <- res`.
	for i := 0; i < numWorkers; i++ {
		<-entered
	}
	time.Sleep(30 * time.Millisecond)
	cancel()

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseline {
			// Now that all workers have exited without draining, confirm resCh closed.
			closeDeadline := time.After(100 * time.Millisecond)
			for {
				select {
				case _, ok := <-resCh:
					if !ok {
						return
					}
				case <-closeDeadline:
					t.Fatal("workers exited after cancel but resCh did not close")
				}
			}
		}
		time.Sleep(5 * time.Millisecond)
	}

	leaked := runtime.NumGoroutine() - baseline
	t.Fatalf("worker pool leaked %d goroutine(s) after context cancellation with full un-drained resCh", leaked)
}
