package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"ZeeCrypt/internal/releasesig"
)

func TestVerifyUpdate(t *testing.T) {
	// This test covers the Ed25519-only path, so the embedded SLH-DSA key is
	// cleared; the hybrid path is TestVerifyUpdateHybrid.
	defer func(a, b string) { releasePublicKey, releaseSLHDSAKey = a, b }(releasePublicKey, releaseSLHDSAKey)
	pub, priv, _ := ed25519.GenerateKey(nil)
	sum := sha256.Sum256([]byte("new exe"))
	sig := releasesig.Sign(priv, "ZeeCrypt.exe", "2.2.0", sum[:])

	releasePublicKey, releaseSLHDSAKey = "", ""
	if verifyUpdate(nil, "2.2.0", sum[:]) != nil {
		t.Fatal("without a release key, updates must not need a signature")
	}

	releasePublicKey = base64.StdEncoding.EncodeToString(pub)
	if err := verifyUpdate(sig, "2.2.0", sum[:]); err != nil {
		t.Fatalf("valid update rejected: %v", err)
	}
	if verifyUpdate(nil, "2.2.0", sum[:]) == nil {
		t.Fatal("missing signature accepted")
	}
	if verifyUpdate(sig, "2.3.0", sum[:]) == nil {
		t.Fatal("old signed release accepted as a newer version")
	}
	other := sha256.Sum256([]byte("tampered exe"))
	if verifyUpdate(sig, "2.2.0", other[:]) == nil {
		t.Fatal("signature accepted for a different exe")
	}
}

func TestVerifyUpdateHybrid(t *testing.T) {
	defer func(a, b string) { releasePublicKey, releaseSLHDSAKey = a, b }(releasePublicKey, releaseSLHDSAKey)
	pub, priv, _ := ed25519.GenerateKey(nil)
	slhPub, slhPriv, _ := releasesig.GenerateSLHKey()
	slhPrivKey, _ := releasesig.ParseSLHPrivateKey(slhPriv)
	sum := sha256.Sum256([]byte("new exe"))
	v1 := releasesig.Sign(priv, "ZeeCrypt.exe", "3.1.0", sum[:])
	v2, err := releasesig.SignV2(priv, slhPrivKey, "ZeeCrypt.exe", "3.1.0", sum[:])
	if err != nil {
		t.Fatal(err)
	}

	// The transition release: the SLH-DSA key isn't embedded yet, a v1 file is enough
	releasePublicKey, releaseSLHDSAKey = base64.StdEncoding.EncodeToString(pub), ""
	if err := verifyUpdate(v1, "3.1.0", sum[:]); err != nil {
		t.Fatalf("v1 before the SLH-DSA key ships: %v", err)
	}

	// From the first build that embeds it, both signatures are required
	releaseSLHDSAKey = slhPub
	if err := verifyUpdate(v2, "3.1.0", sum[:]); err != nil {
		t.Fatalf("valid hybrid update rejected: %v", err)
	}
	if verifyUpdate(v1, "3.1.0", sum[:]) == nil {
		t.Fatal("Ed25519-only release accepted once the SLH-DSA key is embedded")
	}
	if verifyUpdate(nil, "3.1.0", sum[:]) == nil {
		t.Fatal("missing signature accepted")
	}
	if verifyUpdate(v2, "3.2.0", sum[:]) == nil {
		t.Fatal("old signed release accepted as a newer version")
	}
	other := sha256.Sum256([]byte("tampered exe"))
	if verifyUpdate(v2, "3.1.0", other[:]) == nil {
		t.Fatal("signature accepted for a different exe")
	}
	// A release signed by the right Ed25519 key but someone else's SLH-DSA key
	_, otherSLH, _ := releasesig.GenerateSLHKey()
	otherKey, _ := releasesig.ParseSLHPrivateKey(otherSLH)
	forged, _ := releasesig.SignV2(priv, otherKey, "ZeeCrypt.exe", "3.1.0", sum[:])
	if verifyUpdate(forged, "3.1.0", sum[:]) == nil {
		t.Fatal("release with a foreign SLH-DSA signature accepted")
	}
	// ...and the reverse
	_, otherPriv, _ := ed25519.GenerateKey(nil)
	forged, _ = releasesig.SignV2(otherPriv, slhPrivKey, "ZeeCrypt.exe", "3.1.0", sum[:])
	if verifyUpdate(forged, "3.1.0", sum[:]) == nil {
		t.Fatal("release with a foreign Ed25519 signature accepted")
	}
	// A misconfigured build (SLH-DSA key without an Ed25519 key) accepts nothing
	releasePublicKey = ""
	if verifyUpdate(v2, "3.1.0", sum[:]) == nil {
		t.Fatal("update accepted with no Ed25519 release key")
	}
	if !signaturesRequired() {
		t.Fatal("signatures not required with an SLH-DSA key set")
	}
}
