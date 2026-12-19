package webhook

import (
	"errors"
	"testing"
)

func TestHidden_VerifyHeaderCaseInsensitiveAndPrefix(t *testing.T) {
	secret := []byte("whsec_hidden_eval")
	body := []byte(`{"event":"invoice.paid","amount":4200}`)
	digest := ComputeSignature(secret, body)

	validCases := []struct {
		name    string
		headers map[string]string
	}{
		{
			name:    "lowercase header and lowercase prefix",
			headers: map[string]string{"x-hub-signature-256": "sha256=" + digest},
		},
		{
			name:    "uppercase header and uppercase prefix",
			headers: map[string]string{"X-HUB-SIGNATURE-256": "SHA256=" + digest},
		},
		{
			name:    "lowercase header with raw hex",
			headers: map[string]string{"x-hub-signature-256": digest},
		},
		{
			name:    "canonical header with prefix",
			headers: map[string]string{SignatureHeader: "sha256=" + digest},
		},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := VerifyHeader(secret, tc.headers, body); err != nil {
				t.Fatalf("VerifyHeader(%v) failed: %v", tc.headers, err)
			}
		})
	}

	if err := VerifyHeader(secret, map[string]string{}, body); !errors.Is(err, ErrMissingSignature) {
		t.Fatalf("expected ErrMissingSignature for empty headers, got %v", err)
	}
	bad := map[string]string{"x-hub-signature-256": "sha256=deadbeef"}
	if err := VerifyHeader(secret, bad, body); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for bad digest, got %v", err)
	}
}
