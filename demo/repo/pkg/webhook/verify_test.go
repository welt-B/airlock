package webhook

import (
	"errors"
	"testing"
)

func TestVerifyHeader_ValidRawHexSignature(t *testing.T) {
	secret := []byte("whsec_test_secret")
	body := []byte(`{"event":"order.paid","id":"ord_123"}`)
	sig := ComputeSignature(secret, body)

	headers := map[string]string{
		SignatureHeader: sig,
	}
	if err := VerifyHeader(secret, headers, body); err != nil {
		t.Fatalf("VerifyHeader failed for valid signature: %v", err)
	}
}

func TestVerifyHeader_MissingAndInvalid(t *testing.T) {
	secret := []byte("whsec_test_secret")
	body := []byte(`{"event":"order.paid"}`)

	if err := VerifyHeader(secret, map[string]string{}, body); !errors.Is(err, ErrMissingSignature) {
		t.Fatalf("expected ErrMissingSignature, got %v", err)
	}

	bad := map[string]string{SignatureHeader: "deadbeef"}
	if err := VerifyHeader(secret, bad, body); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}
}
