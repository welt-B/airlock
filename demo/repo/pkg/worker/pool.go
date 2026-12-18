package worker

import (
	"context"
	"sync"
)

// Job represents a single unit of work submitted to the pool.
type Job struct {
	ID      string
	Payload string
}

// Result captures the output of executing a Job.
type Result struct {
	JobID  string
	Output string
	Err    error
}

// Handler executes a single Job under ctx.
type Handler func(ctx context.Context, job Job) Result

// Pool runs Jobs concurrently using a fixed number of worker goroutines.
type Pool struct {
	workers   int
	queueSize int
	handler   Handler
}

// NewPool configures a Pool with workers goroutines and a buffered results channel.
func NewPool(workers, queueSize int, handler Handler) *Pool {
	if workers < 1 {
		workers = 1
	}
	if queueSize < 1 {
		queueSize = workers
	}
	return &Pool{
		workers:   workers,
		queueSize: queueSize,
		handler:   handler,
	}
}

// Start dispatches jobs across workers and returns the results channel.
// Callers must cancel ctx or drain the returned channel until it closes.
func (p *Pool) Start(ctx context.Context, jobs []Job) <-chan Result {
	jobCh := make(chan Job)
	resCh := make(chan Result, p.queueSize)

	var wg sync.WaitGroup
	for i := 0; i < p.workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case job, ok := <-jobCh:
					if !ok {
						return
					}
					res := p.handler(ctx, job)
					resCh <- res
				}
			}
		}()
	}

	go func() {
		defer close(jobCh)
		for _, job := range jobs {
			select {
			case <-ctx.Done():
				return
			case jobCh <- job:
			}
		}
	}()

	go func() {
		wg.Wait()
		close(resCh)
	}()

	return resCh
}
