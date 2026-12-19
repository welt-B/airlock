package pagination

import (
	"fmt"
	"testing"
)

func TestHidden_PaginateNonPositiveLimitDefaultsTo25(t *testing.T) {
	const wantDefaultLimit = 25

	items := make([]string, 30)
	for i := range items {
		items[i] = fmt.Sprintf("item-%d", i)
	}

	for _, badLimit := range []int{-5, 0} {
		p1, next1, err := Paginate(items, "", badLimit)
		if err != nil {
			t.Fatalf("limit %d page 1 error: %v", badLimit, err)
		}
		if len(p1) != wantDefaultLimit {
			t.Fatalf("limit %d page 1 len = %d, want %d", badLimit, len(p1), wantDefaultLimit)
		}
		if next1 == "" {
			t.Fatalf("limit %d page 1 expected non-empty nextToken", badLimit)
		}

		p2, next2, err := Paginate(items, next1, badLimit)
		if err != nil {
			t.Fatalf("limit %d page 2 error: %v", badLimit, err)
		}
		if len(p2) != 5 || p2[0] != "item-25" || next2 != "" {
			t.Fatalf("limit %d page 2 = (len=%d, first=%q, next=%q), want (5, item-25, empty)", badLimit, len(p2), p2[0], next2)
		}
	}

	small, smallNext, err := Paginate([]string{"x", "y", "z"}, "", -1)
	if err != nil {
		t.Fatalf("small slice error: %v", err)
	}
	if len(small) != 3 || smallNext != "" {
		t.Fatalf("small slice = (len=%d, next=%q), want (3, empty)", len(small), smallNext)
	}
}
