package keys

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"ZeeCrypt/volume"
)

func newCNSAIdentity(t *testing.T) *Identity {
	t.Helper()
	id, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := id.AddCNSA(); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestCNSAPublicKeyEncoding(t *testing.T) {
	id := newCNSAIdentity(t)
	pub := id.CNSAPublic()
	s := pub.String()
	if !strings.HasPrefix(s, "zeecryptcnsa1") {
		t.Fatalf("unexpected prefix: %.20s", s)
	}
	back, err := ParseCNSAPublicKey(s)
	if err != nil || !back.Equal(pub) || back.Fingerprint() != pub.Fingerprint() {
		t.Fatalf("round trip: %v", err)
	}
	// wrapped in an email, spaces and line breaks
	var wrapped strings.Builder
	for i := 0; i < len(s); i += 60 {
		wrapped.WriteString(s[i:min(i+60, len(s))] + "\r\n  ")
	}
	if back, err = ParseCNSAPublicKey(wrapped.String()); err != nil || !back.Equal(pub) {
		t.Fatalf("wrapped: %v", err)
	}

	// junk, other key kinds, damage, and a newer version
	legacy, _ := Generate()
	for name, bad := range map[string]string{
		"empty":        "",
		"legacy key":   legacy.Public().String(),
		"truncated":    s[:len(s)-10],
		"flipped char": s[:40] + string(rune(s[40]^1)) + s[41:],
		"too long":     strings.Repeat("a", maxPublicKeyText+1),
	} {
		if _, err := ParseCNSAPublicKey(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParsePublicKey(s); err == nil {
		t.Error("a CNSA key parsed as a standard public key")
	}
	_, raw, _ := decode(s)
	raw[0] = cnsaKeyVersion + 1
	if _, err := ParseCNSAPublicKey(encode(publicCNSAHRP, raw)); !errors.Is(err, ErrNewerFormat) {
		t.Errorf("newer version: %v", err)
	}
}

func TestCNSAFingerprintCoversBothKeys(t *testing.T) {
	a, b := newCNSAIdentity(t).CNSAPublic(), newCNSAIdentity(t).CNSAPublic()
	swapKEM := CNSAPublicKey{MLKEM: a.MLKEM, MLDSA: b.MLDSA}
	swapDSA := CNSAPublicKey{MLKEM: b.MLKEM, MLDSA: a.MLDSA}
	seen := map[string]bool{}
	for _, k := range []CNSAPublicKey{a, b, swapKEM, swapDSA} {
		if seen[k.Fingerprint()] {
			t.Fatal("two different keys share a fingerprint")
		}
		seen[k.Fingerprint()] = true
	}
}

func TestCNSAIdentityFile(t *testing.T) {
	alice, bob := newCNSAIdentity(t), newCNSAIdentity(t)
	psk := NewPSK()
	if err := alice.AddCNSAContact("Bob", bob.CNSAPublic()); err != nil {
		t.Fatal(err)
	}
	if err := alice.SetCNSAPSK(0, psk); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id.zeekey")
	if err := alice.Save(path, "pw"); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path, "pw")
	if err != nil {
		t.Fatal(err)
	}
	if !got.HasCNSA() || !got.CNSAPublic().Equal(alice.CNSAPublic()) {
		t.Fatal("CNSA keys changed in the file")
	}
	if len(got.CNSAContacts) != 1 || got.CNSAContacts[0].Name != "Bob" || !bytes.Equal(got.CNSAContacts[0].PSK, psk) ||
		!got.CNSAContacts[0].Key.Equal(bob.CNSAPublic()) {
		t.Fatalf("contacts changed: %+v", got.CNSAContacts)
	}
	// the file says format 3, which older versions refuse
	if !bytes.Contains(alice.marshal(), []byte("# format: 3\n")) {
		t.Error("an identity with CNSA keys must be written as format 3")
	}

	// identities without CNSA keys are written exactly as before
	plain, _ := Generate()
	if !bytes.Contains(plain.marshal(), []byte("# format: 1\n")) {
		t.Error("an identity without CNSA keys changed format")
	}
	if err := plain.Upgrade(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(plain.marshal(), []byte("# format: 2\n")) {
		t.Error("an upgraded identity without CNSA keys changed format")
	}
	// CNSA keys next to upgraded keys
	if err := plain.AddCNSA(); err != nil {
		t.Fatal(err)
	}
	again, err := unmarshal(plain.marshal())
	if err != nil || !again.Upgraded() || !again.HasCNSA() || !again.CNSAPublic().Equal(plain.CNSAPublic()) {
		t.Fatalf("upgraded + CNSA: %v", err)
	}
}

func TestCNSAUnmarshalRejectsJunk(t *testing.T) {
	id := newCNSAIdentity(t)
	good := string(id.marshal())
	lines := strings.Split(strings.TrimSpace(good), "\n")
	var secretLine string
	for _, l := range lines {
		if strings.HasPrefix(l, secretCNSAHRP+"1") {
			secretLine = l
		}
	}
	if secretLine == "" {
		t.Fatal("no CNSA secret line written")
	}
	cases := map[string]string{
		"duplicate secret": good + secretLine + "\n",
		"truncated secret": strings.Replace(good, secretLine, secretLine[:len(secretLine)-8], 1),
		"newer format":     strings.Replace(good, "# format: 3", "# format: 4", 1),
		"contact before key": "# format: 3\ncontactcnsa: " + id.CNSAPublic().String() + " - Bob\n" +
			strings.Join(lines[3:], "\n"),
		"bad contact key": good + "contactcnsa: zeecryptcnsa1qqqq - Bob\n",
		"bad contact psk": good + "contactcnsa: " + id.CNSAPublic().String() + " notasecret Bob\n",
		"missing name":    good + "contactcnsa: " + id.CNSAPublic().String() + " -\n",
	}
	for name, data := range cases {
		if _, err := unmarshal([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := unmarshal([]byte(strings.Replace(good, "# format: 3", "# format: 4", 1))); !errors.Is(err, ErrNewerFormat) {
		t.Errorf("a newer identity format: %v", err)
	}
}

func TestCNSAContactRules(t *testing.T) {
	alice, bob := newCNSAIdentity(t), newCNSAIdentity(t)
	if err := alice.AddCNSAContact("me", alice.CNSAPublic()); err == nil {
		t.Error("added my own key as a contact")
	}
	for _, name := range []string{"", "  ", strings.Repeat("x", 65), "a\nb"} {
		if err := alice.AddCNSAContact(name, bob.CNSAPublic()); err == nil {
			t.Errorf("accepted name %q", name)
		}
	}
	alice.AddCNSAContact("Bob", bob.CNSAPublic())
	alice.AddCNSAContact("Robert", bob.CNSAPublic()) // same key: renamed, not duplicated
	if len(alice.CNSAContacts) != 1 || alice.CNSAContacts[0].Name != "Robert" {
		t.Fatalf("contacts: %+v", alice.CNSAContacts)
	}
	if err := alice.SetCNSAPSK(0, []byte{1, 2}); err == nil {
		t.Error("a short shared secret was accepted")
	}
	if err := alice.SetCNSAPSK(5, nil); err == nil {
		t.Error("set a secret on a missing contact")
	}
	alice.RemoveCNSAContact(7) // out of range: no-op
	alice.RemoveCNSAContact(0)
	if len(alice.CNSAContacts) != 0 {
		t.Error("contact not removed")
	}
}

func TestCNSAEncryptSignAndOpen(t *testing.T) {
	alice, bob := newCNSAIdentity(t), newCNSAIdentity(t)
	psk := NewPSK()
	alice.AddCNSAContact("Bob", bob.CNSAPublic())
	alice.SetCNSAPSK(0, psk)
	bob.AddCNSAContact("Alice", alice.CNSAPublic())
	bob.SetCNSAPSK(0, psk)

	data := bytes.Repeat([]byte("secret "), 5000)
	var vol testBuffer
	err := volume.Encrypt(&vol, bytes.NewReader(data), []volume.Recipient{alice.CNSAContacts[0].Recipient()},
		volume.EncryptOptions{Flags: volume.Flags{CNSA: true}, Signer: alice.CNSASigner()})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	res, err := volume.Decrypt(&out, bytes.NewReader(vol.Bytes()), []volume.Identity{bob.CNSAOpener()},
		volume.DecryptOptions{TrustedSigners: bob.TrustedSigners()})
	if err != nil || !bytes.Equal(out.Bytes(), data) {
		t.Fatal(err)
	}
	if s := res.Signature; !s.Valid || !s.CNSA || s.Name != "Alice" {
		t.Fatalf("signature: %+v", s)
	}
	// someone without the shared secret, and someone else, can't open it
	bobNoPSK := newCNSAIdentity(t)
	for name, opener := range map[string]volume.Identity{"no psk": volume.CNSAIdentity{MLKEM1024: bob.cnsa.kem}, "stranger": bobNoPSK.CNSAOpener()} {
		if _, err := volume.Decrypt(&bytes.Buffer{}, bytes.NewReader(vol.Bytes()), []volume.Identity{opener}, volume.DecryptOptions{}); !errors.Is(err, volume.ErrIncorrect) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// no CNSA keys: no signer, and an opener that opens nothing
	plain, _ := Generate()
	if plain.CNSASigner() != nil {
		t.Error("a signer without CNSA keys")
	}
	if _, err := volume.Decrypt(&bytes.Buffer{}, bytes.NewReader(vol.Bytes()), []volume.Identity{plain.CNSAOpener()}, volume.DecryptOptions{}); !errors.Is(err, volume.ErrIncorrect) {
		t.Errorf("opener without keys: %v", err)
	}
}

// testBuffer is an in-memory io.WriteSeeker (signing needs one)
type testBuffer struct {
	b   []byte
	pos int
}

func (t *testBuffer) Bytes() []byte { return t.b }

func (t *testBuffer) Write(p []byte) (int, error) {
	if end := t.pos + len(p); end > len(t.b) {
		t.b = append(t.b, make([]byte, end-len(t.b))...)
	}
	copy(t.b[t.pos:], p)
	t.pos += len(p)
	return len(p), nil
}

func (t *testBuffer) Seek(off int64, whence int) (int64, error) {
	switch whence {
	case 0:
		t.pos = int(off)
	case 1:
		t.pos += int(off)
	case 2:
		t.pos = len(t.b) + int(off)
	}
	return int64(t.pos), nil
}
