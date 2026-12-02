package keys

import (
	"testing"

	"ZeeCrypt/volume"
)

// An attacker who has broken only Alice's Ed25519 key (e.g. with a quantum
// computer) signs with Ed25519 alone. Alice's contact entry is upgraded, so a
// legacy signature must not be shown as coming from her.
func TestLegacySignatureFromUpgradedContactIsNotNamed(t *testing.T) {
	alice := mustUpgraded(t)
	bob := mustUpgraded(t)
	if _, err := bob.AddContactNote("Alice", alice.Public()); err != nil {
		t.Fatal(err)
	}
	forger := &volume.Signer{Key: alice.ed25519} // no SLH-DSA key
	vol := encryptTo(t, []byte("pay Mallory"), bob.Public().Recipient(), volume.EncryptOptions{Signer: forger})
	_, res, err := decryptWith(vol, bob)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Signature.Valid || res.Signature.Hybrid {
		t.Fatalf("expected a valid legacy signature: %+v", res.Signature)
	}
	if res.Signature.Name != "" {
		t.Fatalf("Ed25519-only signature shown as from %q: %+v", res.Signature.Name, res.Signature)
	}
	if res.Signature.DowngradedFrom != "Alice" {
		t.Fatalf("the downgrade should be reported against Alice: %+v", res.Signature)
	}
}

// A legacy signature from a contact who really only has a legacy key is still
// named, and so is a real hybrid signature from an upgraded contact.
func TestSignaturesStillNamedWhenNotDowngraded(t *testing.T) {
	legacy, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	alice := mustUpgraded(t)
	bob := mustUpgraded(t)
	if _, err := bob.AddContactNote("Legacy Lee", legacy.Public()); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.AddContactNote("Alice", alice.Public()); err != nil {
		t.Fatal(err)
	}

	vol := encryptTo(t, []byte("hi"), bob.Public().Recipient(), volume.EncryptOptions{Signer: &volume.Signer{Key: legacy.ed25519}})
	_, res, err := decryptWith(vol, bob)
	if err != nil {
		t.Fatal(err)
	}
	if res.Signature.Name != "Legacy Lee" || res.Signature.DowngradedFrom != "" {
		t.Fatalf("legacy contact: %+v", res.Signature)
	}

	vol = encryptTo(t, []byte("hi"), bob.Public().Recipient(), volume.EncryptOptions{Signer: alice.Signer()})
	_, res, err = decryptWith(vol, bob)
	if err != nil {
		t.Fatal(err)
	}
	if res.Signature.Name != "Alice" || !res.Signature.Hybrid || res.Signature.DowngradedFrom != "" {
		t.Fatalf("hybrid contact: %+v", res.Signature)
	}
}
