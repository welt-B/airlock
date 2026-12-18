package worker

import (
	"context"
	"testing"
)

func TestPool_ProcessesAllJobsWhenDrained(t *testing.T) {
	pool := NewPool(2, 4, func(ctx context.Context, job Job) Result {
		return Result{JobID: job.ID, Output: "ok:" + job.Payload}
	})

	jobs := []Job{
		{ID: "1", Payload: "a"},
		{ID: "2", Payload: "b"},
		{ID: "3", Payload: "c"},
	}

	got := make(map[string]string)
	for res := range pool.Start(context.Background(), jobs) {
		if res.Err != nil {
			t.Fatalf("job %s failed: %v", res.JobID, res.Err)
		}
		got[res.JobID] = res.Output
	}

	if len(got) != len(jobs) {
		t.Fatalf("expected %d results, got %d", len(jobs), len(got))
	}
	if got["2"] != "ok:b" {
		t.Fatalf("unexpected result for job 2: %q", got["2"])
	}
}
