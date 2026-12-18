package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

// SignatureHeader is the standard webhook HMAC-SHA256 header name.
const SignatureHeader = "X-Hub-Signature-256"

var (
	// ErrMissingSignature indicates the webhook request did not include the expected header.
	ErrMissingSignature = errors.New("webhook: missing X-Hub-Signature-256 header")
	// ErrInvalidSignature indicates the decoded signature does not match the payload HMAC.
	ErrInvalidSignature = errors.New("webhook: invalid HMAC-SHA256 signature")
)

// ComputeSignature returns the lowercase hex-encoded HMAC-SHA256 digest of body.
func ComputeSignature(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifySignature compares a hex-encoded HMAC-SHA256 digest against body using constant time.
func VerifySignature(secret []byte, signatureHex string, body []byte) bool {
	got, err := hex.DecodeString(signatureHex)
	if err != nil {
		return false
	}

	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	expected := mac.Sum(nil)
	return hmac.Equal(got, expected)
}

// VerifyHeader extracts the signature header from headers and verifies body against secret.
func VerifyHeader(secret []byte, headers map[string]string, body []byte) error {
	sig := headers[SignatureHeader]
	if sig == "" {
		return ErrMissingSignature
	}
	if !VerifySignature(secret, sig, body) {
		return ErrInvalidSignature
	}
	return nil
}
