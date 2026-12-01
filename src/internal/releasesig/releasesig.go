// Package releasesig signs and verifies ZeeCrypt release files (minisign
// style): an Ed25519 signature over a short text naming the file, its
// version and its SHA-256. Signing the version stops an old release from
// being served again as a newer one (a downgrade).
//
// A .sig file is human-readable: the signed text, then a "signature:" line.
//
// Since v3.1 a release can also carry an SLH-DSA signature (v2 files, see
// SignV2): Ed25519 and SLH-DSA signatures over the same text, both required.
package releasesig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/cloudflare/circl/sign/slhdsa"
)

const header = "zeecrypt-release-signature-v1"

// Message is the exact text that gets signed
func Message(fileName, version string, sha256sum []byte) []byte {
	v := strings.TrimPrefix(strings.TrimSpace(version), "v")
	return []byte(fmt.Sprintf("%s\nfile: %s\nversion: %s\nsha256: %x\n", header, fileName, v, sha256sum))
}

// Sign returns the contents of the .sig file
func Sign(priv ed25519.PrivateKey, fileName, version string, sha256sum []byte) []byte {
	msg := Message(fileName, version, sha256sum)
	sig := ed25519.Sign(priv, msg)
	return append(msg, []byte("signature: "+base64.StdEncoding.EncodeToString(sig)+"\n")...)
}

// Verify checks a .sig file against the file the caller downloaded: it must
// name exactly this file, version and hash, and carry a valid signature
func Verify(pub ed25519.PublicKey, sigFile []byte, fileName, version string, sha256sum []byte) error {
	sigFile = bytes.ReplaceAll(sigFile, []byte("\r\n"), []byte("\n"))
	want := Message(fileName, version, sha256sum)
	if !bytes.HasPrefix(sigFile, want) {
		return errors.New("signature is for a different file, version or hash")
	}
	rest := strings.TrimSuffix(string(sigFile[len(want):]), "\n")
	b64, ok := strings.CutPrefix(rest, "signature: ")
	if !ok {
		return errors.New("malformed signature file")
	}
	sig, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("malformed signature")
	}
	if !ed25519.Verify(pub, want, sig) {
		return errors.New("invalid signature")
	}
	return nil
}

// ParsePublicKey decodes a base64 Ed25519 public key
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("not an Ed25519 public key")
	}
	return ed25519.PublicKey(b), nil
}

// ParsePrivateKey decodes a base64 Ed25519 seed (32 bytes)
func ParsePrivateKey(s string) (ed25519.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.SeedSize {
		return nil, errors.New("not an Ed25519 private key (base64 32-byte seed)")
	}
	return ed25519.NewKeyFromSeed(b), nil
}

// ---------- Hybrid (v2): Ed25519 + SLH-DSA ----------
//
// A v2 .sig file carries two signatures over the same text (which names
// "zeecrypt-release-signature-v2", the file, the version and the SHA-256):
//
//	zeecrypt-release-signature-v2
//	file: ZeeCrypt.exe
//	version: 3.1.0
//	sha256: <hex>
//	signature: <base64 Ed25519>
//	slhdsa-signature: <base64 SLH-DSA-SHAKE-192s>
//
// An updater that embeds an SLH-DSA key accepts only v2 files, and only if
// BOTH signatures verify. The SLH-DSA half relies on hash functions alone and
// is unrelated to the elliptic-curve and lattice assumptions elsewhere.

const headerV2 = "zeecrypt-release-signature-v2"

// SLHParams is the SLH-DSA parameter set for release signatures: the small
// SHAKE variant at security category 3. A release is signed a few times a
// year, so its slow signing doesn't matter; the 16,224-byte signature is
// downloaded once per update.
const SLHParams = slhdsa.SHAKE_192s

var slhContext = []byte("zeecrypt release signature")

// MaxSigFileSize is the most an updater should read of a .sig file
const MaxSigFileSize = 64 << 10

// MessageV2 is the exact text both signatures cover
func MessageV2(fileName, version string, sha256sum []byte) []byte {
	v := strings.TrimPrefix(strings.TrimSpace(version), "v")
	return []byte(fmt.Sprintf("%s\nfile: %s\nversion: %s\nsha256: %x\n", headerV2, fileName, v, sha256sum))
}

// SignV2 returns the contents of a v2 .sig file
func SignV2(priv ed25519.PrivateKey, slh *slhdsa.PrivateKey, fileName, version string, sha256sum []byte) ([]byte, error) {
	msg := MessageV2(fileName, version, sha256sum)
	slhSig, err := slhdsa.SignRandomized(slh, rand.Reader, slhdsa.NewMessage(msg), slhContext)
	if err != nil {
		return nil, err
	}
	out := append([]byte{}, msg...)
	out = append(out, []byte("signature: "+base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))+"\n")...)
	out = append(out, []byte("slhdsa-signature: "+base64.StdEncoding.EncodeToString(slhSig)+"\n")...)
	return out, nil
}

// VerifyV2 checks a v2 .sig file against the file the caller downloaded. It
// must name exactly this file, version and hash, and BOTH signatures must be
// valid: a file with either one missing, invalid or swapped is rejected.
func VerifyV2(pub ed25519.PublicKey, slh *slhdsa.PublicKey, sigFile []byte, fileName, version string, sha256sum []byte) error {
	if len(sigFile) > MaxSigFileSize {
		return errors.New("signature file too large")
	}
	sigFile = bytes.ReplaceAll(sigFile, []byte("\r\n"), []byte("\n"))
	want := MessageV2(fileName, version, sha256sum)
	if !bytes.HasPrefix(sigFile, want) {
		return errors.New("signature is for a different file, version or hash")
	}
	lines := strings.Split(strings.TrimSuffix(string(sigFile[len(want):]), "\n"), "\n")
	if len(lines) != 2 {
		return errors.New("malformed signature file")
	}
	edB64, ok1 := strings.CutPrefix(lines[0], "signature: ")
	slhB64, ok2 := strings.CutPrefix(lines[1], "slhdsa-signature: ")
	if !ok1 || !ok2 {
		return errors.New("malformed signature file")
	}
	edSig, err1 := base64.StdEncoding.DecodeString(edB64)
	slhSig, err2 := base64.StdEncoding.DecodeString(slhB64)
	if err1 != nil || err2 != nil || len(edSig) != ed25519.SignatureSize {
		return errors.New("malformed signature")
	}
	// Check both before answering, so a failure doesn't say which one
	okEd := ed25519.Verify(pub, want, edSig)
	okSLH := slhdsa.Verify(slh, slhdsa.NewMessage(want), slhSig, slhContext)
	if !okEd || !okSLH {
		return errors.New("invalid signature")
	}
	return nil
}

// ParseSLHPublicKey decodes a base64 SLH-DSA public key
func ParseSLHPublicKey(s string) (*slhdsa.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	k := &slhdsa.PublicKey{ID: SLHParams}
	if err != nil || len(b) != SLHParams.Scheme().PublicKeySize() || k.UnmarshalBinary(b) != nil {
		return nil, errors.New("not an SLH-DSA public key")
	}
	return k, nil
}

// ParseSLHPrivateKey decodes a base64 SLH-DSA private key
func ParseSLHPrivateKey(s string) (*slhdsa.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	k := &slhdsa.PrivateKey{ID: SLHParams}
	if err != nil || len(b) != SLHParams.Scheme().PrivateKeySize() || k.UnmarshalBinary(b) != nil {
		return nil, errors.New("not an SLH-DSA private key")
	}
	return k, nil
}

// GenerateSLHKey makes a new SLH-DSA release key pair, base64 encoded
func GenerateSLHKey() (pub, priv string, err error) {
	p, s, err := slhdsa.GenerateKey(rand.Reader, SLHParams)
	if err != nil {
		return "", "", err
	}
	pb, err := p.MarshalBinary()
	if err != nil {
		return "", "", err
	}
	sb, err := s.MarshalBinary()
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(pb), base64.StdEncoding.EncodeToString(sb), nil
}
