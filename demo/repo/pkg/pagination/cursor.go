package pagination

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// ErrInvalidCursor is returned when a pagination token cannot be decoded.
var ErrInvalidCursor = errors.New("pagination: invalid cursor")

// Cursor identifies the offset for the next page of results.
type Cursor struct {
	Offset int `json:"offset"`
}

// EncodeCursor serializes c into a base64 token.
func EncodeCursor(c Cursor) string {
	raw, _ := json.Marshal(c)
	return base64.StdEncoding.EncodeToString(raw)
}

// DecodeCursor parses a base64-encoded cursor token produced by EncodeCursor.
func DecodeCursor(token string) (Cursor, error) {
	if token == "" {
		return Cursor{Offset: 0}, nil
	}

	raw, err := base64.StdEncoding.DecodeString(token)
	if err != nil {
		return Cursor{}, fmt.Errorf("%w: %v", ErrInvalidCursor, err)
	}

	var c Cursor
	if err := json.Unmarshal(raw, &c); err != nil {
		return Cursor{}, fmt.Errorf("%w: %v", ErrInvalidCursor, err)
	}
	if c.Offset < 0 {
		return Cursor{}, fmt.Errorf("%w: negative offset %d", ErrInvalidCursor, c.Offset)
	}
	return c, nil
}

// Paginate returns a single page slice starting at token with up to limit elements.
func Paginate(items []string, token string, limit int) (page []string, nextToken string, err error) {
	c, err := DecodeCursor(token)
	if err != nil {
		return nil, "", err
	}

	start := c.Offset
	if start >= len(items) {
		return []string{}, "", nil
	}

	end := start + limit
	if end > len(items) {
		end = len(items)
	}

	page = make([]string, end-start)
	copy(page, items[start:end])

	if end < len(items) {
		nextToken = EncodeCursor(Cursor{Offset: end})
	}
	return page, nextToken, nil
}
