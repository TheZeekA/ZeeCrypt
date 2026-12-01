package volume

import (
	"errors"

	"github.com/cloudflare/circl/sign/slhdsa"
)

// Helpers for SLH-DSA keys (SLHParams), so callers needn't know the library

// SLHPublicKeySize is a public key's size in bytes
func SLHPublicKeySize() int { return slhPubSize }

// SLHPrivateKeySize is a private key's size in bytes
func SLHPrivateKeySize() int { return slhScheme.PrivateKeySize() }

// ParseSLHPublic reads a public key, checking its length
func ParseSLHPublic(b []byte) (slhdsa.PublicKey, error) {
	k := slhdsa.PublicKey{ID: SLHParams}
	if len(b) != slhPubSize {
		return k, errors.New("bad SLH-DSA public key")
	}
	if err := k.UnmarshalBinary(b); err != nil {
		return k, err
	}
	return k, nil
}

// ParseSLHPrivate reads a private key, checking its length
func ParseSLHPrivate(b []byte) (*slhdsa.PrivateKey, error) {
	k := slhdsa.PrivateKey{ID: SLHParams}
	if len(b) != slhScheme.PrivateKeySize() {
		return nil, errors.New("bad SLH-DSA private key")
	}
	if err := k.UnmarshalBinary(b); err != nil {
		return nil, err
	}
	return &k, nil
}
