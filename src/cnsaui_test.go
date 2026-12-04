package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ZeeCrypt/keys"
	"ZeeCrypt/volume"
)

func cnsaIdentity(t *testing.T) *keys.Identity {
	t.Helper()
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := id.AddCNSA(); err != nil {
		t.Fatal(err)
	}
	return id
}

// End to end through work(): a password volume in CNSA 2.0 mode, opened again
// without the user having to say it is one
func TestCNSAPasswordEndToEnd(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "f.bin")
	data := randBytes(t, 50000)
	writeFile(t, in, data)

	vol, st := encrypt(t, []string{in}, "a long passphrase for a weaker KDF", nil, func() { cnsaMode = true })
	mustStatus(t, st, "Completed")
	os.Remove(in)

	h := readHeaderOf(t, vol)
	if h.Version != volume.VersionCNSA || !h.Flags.CNSA || len(h.Stanzas) != 1 || h.Stanzas[0].Type != volume.StanzaCNSAPass {
		t.Fatalf("header: version %s flags %+v stanzas %d", h.Version, h.Flags, len(h.Stanzas))
	}

	out, st := decrypt(t, vol, "a long passphrase for a weaker KDF", nil, nil)
	mustStatus(t, st, "Completed")
	mustContent(t, out, data)
	os.Remove(out)

	// the generic wrong-password message, and nothing left behind
	_, st = decrypt(t, vol, "wrong", nil, nil)
	mustStatus(t, st, "password is incorrect")
	mustOnly(t, dir, "f.bin.zee")
}

func TestCNSAKeysEndToEnd(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "f.bin")
	data := randBytes(t, 20000)
	writeFile(t, in, data)

	alice, bob := cnsaIdentity(t), cnsaIdentity(t)
	psk := keys.NewPSK()
	t.Cleanup(func() { closeIdentity(); cnsaExtra = nil })
	useIdentity(alice, "", "")
	if err := alice.AddCNSAContact("Bob", bob.CNSAPublic()); err != nil {
		t.Fatal(err)
	}
	alice.SetCNSAPSK(0, psk)
	cnsaSelected = []bool{true}
	encryptToSelf = false
	signVolumes = true

	vol, st := encrypt(t, []string{in}, "", nil, func() { cnsaMode = true })
	mustStatus(t, st, "Completed")
	os.Remove(in)

	h := readHeaderOf(t, vol)
	if h.Version != volume.VersionCNSA || len(h.Stanzas) != 1 || h.Stanzas[0].Type != volume.StanzaCNSAKEMPSK || !h.Flags.Signed {
		t.Fatalf("header: version %s stanzas %+v flags %+v", h.Version, h.Stanzas, h.Flags)
	}

	// Bob with the secret and Alice as a contact: opened, signed by Alice
	bob.AddCNSAContact("Alice", alice.CNSAPublic())
	bob.SetCNSAPSK(0, psk)
	useIdentity(bob, "", "")
	out, st := decrypt(t, vol, "", nil, nil)
	mustStatus(t, st, "signed by Alice, ML-DSA-87")
	mustContent(t, out, data)
	os.Remove(out)

	// without Alice as a contact the signer is unknown but still valid
	bob.RemoveCNSAContact(0)
	bob.AddCNSAContact("Carol", cnsaIdentity(t).CNSAPublic())
	bob.SetCNSAPSK(0, psk)
	useIdentity(bob, "", "")
	out, st = decrypt(t, vol, "", nil, nil)
	mustStatus(t, st, "signed by unknown")
	os.Remove(out)

	// without the shared secret: refused, no output
	bob.SetCNSAPSK(0, nil)
	_, st = decrypt(t, vol, "", nil, nil)
	mustStatus(t, st, "can't open this volume")
	mustOnly(t, dir, "f.bin.zee")
}

func TestCNSAModeRefusals(t *testing.T) {
	t.Cleanup(func() { closeIdentity(); cnsaMode = false; deniability = false; useSecurityKey = false; paranoid = false })
	setup()
	cnsaMode = true
	password = "pw"
	if msg := cnsaProblem(); msg != "" {
		t.Fatalf("a plain password is fine in CNSA mode, got %q", msg)
	}
	for name, set := range map[string]func(){
		"deniability":   func() { deniability = true },
		"security key":  func() { useSecurityKey = true },
		"paranoid":      func() { paranoid = true },
		"signing":       func() { signVolumes = true },
		"nothing given": func() { password = "" },
	} {
		setup()
		useSecurityKey, signVolumes, deniability, paranoid = false, false, false, false
		cnsaMode, password = true, "pw"
		set()
		if cnsaProblem() == "" {
			t.Errorf("%s: no problem reported", name)
		}
	}
	// signing is fine once there are CNSA keys
	setup()
	useSecurityKey, deniability, paranoid = false, false, false
	useIdentity(cnsaIdentity(t), "", "")
	cnsaMode, password, signVolumes = true, "pw", true
	if msg := cnsaProblem(); msg != "" {
		t.Errorf("signing with CNSA keys refused: %q", msg)
	}
	// but an identity with only the standard keys can't sign in this mode
	plain, _ := keys.Generate()
	useIdentity(plain, "", "")
	if !strings.Contains(cnsaProblem(), "needs CNSA keys") {
		t.Errorf("signing without CNSA keys: %q", cnsaProblem())
	}
}

// Standard volumes are untouched by the new mode
func TestStandardModeUnchangedByCNSA(t *testing.T) {
	setup()
	if cnsaMode || volumeIsCNSA {
		t.Fatal("CNSA state leaked past resetUI")
	}
	for _, typ := range []byte{volume.StanzaCNSAKEM, volume.StanzaCNSAKEMPSK} {
		if !isRecipientStanza(typ) {
			t.Errorf("stanza %d not treated as a recipient", typ)
		}
	}
	if isRecipientStanza(volume.StanzaCNSAPass) || isRecipientStanza(volume.StanzaPassword) {
		t.Error("a password stanza was treated as a recipient")
	}
}
