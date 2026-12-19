package pagination

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestHidden_CursorRawURLEncoding(t *testing.T) {
	tok := EncodeCursor(Cursor{Offset: 42})
	if strings.ContainsAny(tok, "+/=") {
		t.Fatalf("EncodeCursor produced non-URL-safe or padded token %q", tok)
	}

	got, err := DecodeCursor(tok)
	if err != nil || got.Offset != 42 {
		t.Fatalf("DecodeCursor(%q) = (%+v, %v), want offset 42", tok, got, err)
	}

	urlSafe := base64.RawURLEncoding.EncodeToString([]byte(`{"offset":13,"pad":">>>???"}`))
	if !strings.Contains(urlSafe, "-") || !strings.Contains(urlSafe, "_") {
		t.Fatalf("test fixture token %q must contain both '-' and '_'", urlSafe)
	}
	if strings.Contains(urlSafe, "=") {
		t.Fatalf("test fixture token %q must be unpadded", urlSafe)
	}

	gotURL, err := DecodeCursor(urlSafe)
	if err != nil || gotURL.Offset != 13 {
		t.Fatalf("DecodeCursor(%q) = (%+v, %v), want offset 13", urlSafe, gotURL, err)
	}

	items := []string{"a", "b", "c", "d", "e"}
	_, nextTok, err := Paginate(items, "", 2)
	if err != nil {
		t.Fatalf("Paginate error: %v", err)
	}
	if nextTok == "" || strings.ContainsAny(nextTok, "+/=") {
		t.Fatalf("Paginate emitted non-RawURL cursor %q", nextTok)
	}
}
