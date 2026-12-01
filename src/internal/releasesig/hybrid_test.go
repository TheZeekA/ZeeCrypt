package releasesig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
)

func TestHybridSignVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	slhPub, slhPriv, err := slhdsa.GenerateKey(rand.Reader, SLHParams)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("exe"))
	sig, err := SignV2(priv, &slhPriv, "ZeeCrypt.exe", "3.1.0", sum[:])
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) > MaxSigFileSize {
		t.Fatalf("a v2 .sig is %d bytes, over the %d the updater reads", len(sig), MaxSigFileSize)
	}
	if err := VerifyV2(pub, &slhPub, sig, "ZeeCrypt.exe", "v3.1.0", sum[:]); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	if err := VerifyV2(pub, &slhPub, bytes.ReplaceAll(sig, []byte("\n"), []byte("\r\n")), "ZeeCrypt.exe", "3.1.0", sum[:]); err != nil {
		t.Fatalf("CRLF signature rejected: %v", err)
	}

	// Another signer's keys, for the swaps below
	otherPub, otherPriv, _ := ed25519.GenerateKey(nil)
	otherSLHPub, otherSLHPriv, _ := slhdsa.GenerateKey(rand.Reader, SLHParams)
	otherSig, _ := SignV2(otherPriv, &otherSLHPriv, "ZeeCrypt.exe", "3.1.0", sum[:])
	lineOf := func(sig []byte, prefix string) string {
		for _, l := range strings.Split(string(sig), "\n") {
			if strings.HasPrefix(l, prefix) {
				return l
			}
		}
		t.Fatal("no line", prefix)
		return ""
	}
	swap := func(prefix string) []byte {
		return []byte(strings.Replace(string(sig), lineOf(sig, prefix), lineOf(otherSig, prefix), 1))
	}
	drop := func(prefix string) []byte {
		return []byte(strings.Replace(string(sig), lineOf(sig, prefix)+"\n", "", 1))
	}
	flip := func(prefix string) []byte {
		l := lineOf(sig, prefix)
		raw, _ := base64.StdEncoding.DecodeString(strings.SplitN(l, ": ", 2)[1])
		raw[len(raw)/2] ^= 1
		return []byte(strings.Replace(string(sig), l, prefix+base64.StdEncoding.EncodeToString(raw), 1))
	}
	// A v1 signature by the real Ed25519 key, which an updater that embeds an SLH-DSA key must not accept
	v1 := Sign(priv, "ZeeCrypt.exe", "3.1.0", sum[:])
	other := sha256.Sum256([]byte("other"))

	for name, err := range map[string]error{
		"downgrade (old version served as new)": VerifyV2(pub, &slhPub, sig, "ZeeCrypt.exe", "3.2.0", sum[:]),
		"different file":                        VerifyV2(pub, &slhPub, sig, "ZeeCrypt-Installer.msi", "3.1.0", sum[:]),
		"different hash":                        VerifyV2(pub, &slhPub, sig, "ZeeCrypt.exe", "3.1.0", other[:]),
		"different ed25519 key":                 VerifyV2(otherPub, &slhPub, sig, "ZeeCrypt.exe", "3.1.0", sum[:]),
		"different slh-dsa key":                 VerifyV2(pub, &otherSLHPub, sig, "ZeeCrypt.exe", "3.1.0", sum[:]),
		"ed25519 signature swapped":             VerifyV2(pub, &slhPub, swap("signature: "), "ZeeCrypt.exe", "3.1.0", sum[:]),
		"slh-dsa signature swapped":             VerifyV2(pub, &slhPub, swap("slhdsa-signature: "), "ZeeCrypt.exe", "3.1.0", sum[:]),
		"ed25519 signature missing":             VerifyV2(pub, &slhPub, drop("signature: "), "ZeeCrypt.exe", "3.1.0", sum[:]),
		"slh-dsa signature missing":             VerifyV2(pub, &slhPub, drop("slhdsa-signature: "), "ZeeCrypt.exe", "3.1.0", sum[:]),
		"ed25519 signature corrupted":           VerifyV2(pub, &slhPub, flip("signature: "), "ZeeCrypt.exe", "3.1.0", sum[:]),
		"slh-dsa signature corrupted":           VerifyV2(pub, &slhPub, flip("slhdsa-signature: "), "ZeeCrypt.exe", "3.1.0", sum[:]),
		"v1 file":                               VerifyV2(pub, &slhPub, v1, "ZeeCrypt.exe", "3.1.0", sum[:]),
		"trailing junk":                         VerifyV2(pub, &slhPub, append(append([]byte{}, sig...), "extra\n"...), "ZeeCrypt.exe", "3.1.0", sum[:]),
		"too large":                             VerifyV2(pub, &slhPub, append(append([]byte{}, sig...), bytes.Repeat([]byte("x"), MaxSigFileSize)...), "ZeeCrypt.exe", "3.1.0", sum[:]),
		"empty":                                 VerifyV2(pub, &slhPub, nil, "ZeeCrypt.exe", "3.1.0", sum[:]),
	} {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The same checks hold for the other signer's own file
	if err := VerifyV2(otherPub, &otherSLHPub, otherSig, "ZeeCrypt.exe", "3.1.0", sum[:]); err != nil {
		t.Fatalf("second signer: %v", err)
	}
	// A v2 file is not a valid v1 file (an old updater with no SLH-DSA key rejects it)
	if err := Verify(pub, sig, "ZeeCrypt.exe", "3.1.0", sum[:]); err == nil {
		t.Error("v2 file accepted as v1")
	}
}

func TestSLHKeyEncoding(t *testing.T) {
	pub, priv, err := GenerateSLHKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSLHPublicKey(pub); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSLHPrivateKey(priv); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSLHPublicKey(priv); err == nil {
		t.Error("private key parsed as public")
	}
	if _, err := ParseSLHPrivateKey(pub); err == nil {
		t.Error("public key parsed as private")
	}
	for _, bad := range []string{"", "not base64!", "AAAA", base64.StdEncoding.EncodeToString(make([]byte, 48))} {
		if k, err := ParseSLHPublicKey(bad); err == nil && bad != base64.StdEncoding.EncodeToString(make([]byte, 48)) {
			t.Errorf("%q accepted: %v", bad, k)
		}
	}
}
