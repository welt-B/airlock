package pagination

import "testing"

func TestPaginate_PositiveLimitPagesThroughItems(t *testing.T) {
	items := []string{"a", "b", "c", "d", "e"}

	p1, tok1, err := Paginate(items, "", 2)
	if err != nil {
		t.Fatalf("page 1 error: %v", err)
	}
	if len(p1) != 2 || p1[0] != "a" || p1[1] != "b" {
		t.Fatalf("unexpected page 1: %v", p1)
	}
	if tok1 == "" {
		t.Fatalf("expected nextToken after page 1")
	}

	p2, tok2, err := Paginate(items, tok1, 2)
	if err != nil {
		t.Fatalf("page 2 error: %v", err)
	}
	if len(p2) != 2 || p2[0] != "c" || p2[1] != "d" {
		t.Fatalf("unexpected page 2: %v", p2)
	}

	p3, tok3, err := Paginate(items, tok2, 2)
	if err != nil {
		t.Fatalf("page 3 error: %v", err)
	}
	if len(p3) != 1 || p3[0] != "e" || tok3 != "" {
		t.Fatalf("unexpected page 3: %v, next=%q", p3, tok3)
	}
}

func TestDecodeCursor_RejectsNegativeOffset(t *testing.T) {
	tok := EncodeCursor(Cursor{Offset: -1})
	if _, err := DecodeCursor(tok); err == nil {
		t.Fatalf("expected error for negative offset cursor")
	}
}
