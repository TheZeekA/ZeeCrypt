package keys

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ZeeCrypt/volume"
)

func mustUpgraded(t testing.TB) *Identity {
	t.Helper()
	id, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := id.Upgrade(); err != nil {
		t.Fatal(err)
	}
	return id
}

func encryptTo(t *testing.T, data []byte, r volume.Recipient, opts volume.EncryptOptions) []byte {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "v-*")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := volume.Encrypt(f, bytes.NewReader(data), []volume.Recipient{r}, opts); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(f.Name())
	return b
}

func decryptWith(vol []byte, id *Identity) ([]byte, volume.Result, error) {
	var out bytes.Buffer
	res, err := volume.Decrypt(&out, bytes.NewReader(vol), []volume.Identity{id.Opener()}, volume.DecryptOptions{TrustedSigners: id.TrustedSigners()})
	return out.Bytes(), res, err
}

func TestUpgradedPublicKeyEncoding(t *testing.T) {
	id := mustUpgraded(t)
	pub := id.Public()
	if !pub.Upgraded() || pub.Kind() != "upgraded" || id.LegacyPublic().Kind() != "legacy" {
		t.Fatal("kinds")
	}
	s := pub.String()
	if !strings.HasPrefix(s, "zeecryptpq1") {
		t.Fatalf("prefix %q", s[:14])
	}
	p, err := ParsePublicKey(s)
	if err != nil || !p.Equal(pub) || p.Fingerprint() != pub.Fingerprint() {
		t.Fatalf("parse: %v", err)
	}
	// Wrapped across lines, as in a saved .pub file
	var wrapped strings.Builder
	for i := 0; i < len(s); i += 64 {
		wrapped.WriteString(s[i:min(i+64, len(s))] + "\n")
	}
	if p, err := ParsePublicKey(wrapped.String()); err != nil || !p.Equal(pub) {
		t.Fatalf("wrapped: %v", err)
	}
	// The legacy key is a different key with a different fingerprint
	if pub.Equal(id.LegacyPublic()) || pub.Fingerprint() == id.LegacyPublic().Fingerprint() {
		t.Fatal("upgraded key equals its legacy key")
	}
	// Truncated, extended, and a newer version byte
	for name, bad := range map[string]string{
		"truncated": s[:len(s)-20],
		"empty":     "zeecryptpq1",
		"huge":      "zeecryptpq1" + strings.Repeat("q", maxPublicKeyText+1),
	} {
		if _, err := ParsePublicKey(bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	_, raw, _ := decode(s)
	raw[0] = pqKeyVersion + 1
	if _, err := ParsePublicKey(encode(publicPQHRP, raw)); !errors.Is(err, ErrNewerFormat) {
		t.Errorf("newer key version: %v", err)
	}
}

// G1: the fingerprint covers every component, so swapping any one changes it
func TestFingerprintCoversEveryComponent(t *testing.T) {
	a, b := mustUpgraded(t), mustUpgraded(t)
	base := a.Public()
	if base.Fingerprint() == "" {
		t.Fatal("empty")
	}
	swaps := map[string]func(p *PublicKey){
		"x25519":    func(p *PublicKey) { p.X25519 = b.Public().X25519 },
		"ed25519":   func(p *PublicKey) { p.Ed25519 = b.Public().Ed25519 },
		"mlkem768":  func(p *PublicKey) { p.MLKEM = b.Public().MLKEM },
		"mlkem1024": func(p *PublicKey) { p.MLKEM1024 = b.Public().MLKEM1024 },
		"frodo":     func(p *PublicKey) { p.Frodo = b.Public().Frodo },
		"slh":       func(p *PublicKey) { p.SLH = b.Public().SLH },
	}
	for name, swap := range swaps {
		p := base
		swap(&p)
		if p.Fingerprint() == base.Fingerprint() {
			t.Errorf("swapping %s keeps the fingerprint", name)
		}
	}
	// A legacy key's fingerprint covers X25519 and ML-KEM too
	l := a.LegacyPublic()
	l2 := l
	l2.MLKEM = b.LegacyPublic().MLKEM
	if l.Fingerprint() == l2.Fingerprint() {
		t.Error("legacy fingerprint ignores ML-KEM")
	}
	// ...and signers are identified by signing keys alone
	if a.Public().SigningFingerprint() == a.LegacyPublic().SigningFingerprint() {
		t.Error("hybrid and legacy signing fingerprints are equal")
	}
}

func TestUpgradeKeepsOldKeys(t *testing.T) {
	id, _ := Generate()
	before := id.Public()
	if id.Upgraded() {
		t.Fatal("new identity already upgraded")
	}
	if err := id.Upgrade(); err != nil {
		t.Fatal(err)
	}
	after := id.Public()
	if !before.sameLegacyKey(after) || !before.Equal(id.LegacyPublic()) {
		t.Fatal("upgrade changed the existing keys")
	}
	f1 := id.Public().Fingerprint()
	if err := id.Upgrade(); err != nil || id.Public().Fingerprint() != f1 {
		t.Fatal("a second upgrade changed the keys")
	}
}

func TestEncryptToEveryKind(t *testing.T) {
	data := []byte("round trip data")
	alice := mustUpgraded(t)
	old, _ := Generate()
	for name, c := range map[string]struct {
		target *Identity
		pub    PublicKey
		psk    []byte
		typ    byte
	}{
		"legacy":           {old, old.Public(), nil, volume.StanzaRecipient},
		"legacy+psk":       {old, old.Public(), NewPSK(), volume.StanzaRecipientPSK},
		"upgraded":         {alice, alice.Public(), nil, volume.StanzaPQ},
		"upgraded+psk":     {alice, alice.Public(), NewPSK(), volume.StanzaPQPSK},
		"upgraded, legacy": {alice, alice.LegacyPublic(), nil, volume.StanzaRecipient},
	} {
		contact := Contact{Name: "c", Key: c.pub, PSK: c.psk}
		vol := encryptTo(t, data, contact.Recipient(), volume.EncryptOptions{})
		h, err := volume.ReadHeader(bytes.NewReader(vol), false)
		if err != nil || h.Stanzas[0].Type != c.typ {
			t.Fatalf("%s: stanza type %v (%v)", name, h.Stanzas[0].Type, err)
		}
		// The recipient holds the same secret as one of their contacts
		me := *c.target
		me.Contacts = []Contact{{Name: "sender", PSK: c.psk, Key: mustUpgraded(t).Public()}}
		got, _, err := decryptWith(vol, &me)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%s: %v", name, err)
		}
		if c.psk != nil {
			me.Contacts[0].PSK = NewPSK()
			if _, _, err := decryptWith(vol, &me); !errors.Is(err, volume.ErrIncorrect) {
				t.Fatalf("%s wrong psk: %v", name, err)
			}
			me.Contacts = nil
			if _, _, err := decryptWith(vol, &me); !errors.Is(err, volume.ErrIncorrect) {
				t.Fatalf("%s no psk: %v", name, err)
			}
		}
	}
}

func TestHybridSigningThroughIdentity(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA signing is slow")
	}
	alice, bob := mustUpgraded(t), mustUpgraded(t)
	if _, err := bob.AddContactNote("Alice", alice.Public()); err != nil {
		t.Fatal(err)
	}
	vol := encryptTo(t, []byte("signed"), bob.Public().Recipient(), volume.EncryptOptions{Signer: alice.Signer()})
	_, res, err := decryptWith(vol, bob)
	if err != nil {
		t.Fatal(err)
	}
	if s := res.Signature; !s.Valid || !s.Hybrid || s.Name != "Alice" {
		t.Fatalf("status %+v", s)
	}
	// A legacy identity signs the old way; a contact with the legacy key matches
	old, _ := Generate()
	bob2 := mustUpgraded(t)
	bob2.AddContact("Old", old.Public())
	vol = encryptTo(t, []byte("signed"), bob2.Public().Recipient(), volume.EncryptOptions{Signer: old.Signer()})
	_, res, err = decryptWith(vol, bob2)
	if err != nil || !res.Signature.Valid || res.Signature.Hybrid || res.Signature.Name != "Old" {
		t.Fatalf("legacy signature: %+v %v", res.Signature, err)
	}
}

func TestContactUpgradeInPlace(t *testing.T) {
	me, _ := Generate()
	them := mustUpgraded(t)
	if err := me.AddContact("Them", them.LegacyPublic()); err != nil {
		t.Fatal(err)
	}
	psk := NewPSK()
	if err := me.SetPSK(0, psk); err != nil {
		t.Fatal(err)
	}
	upgraded, err := me.AddContactNote("Them", them.Public())
	if err != nil || !upgraded || len(me.Contacts) != 1 {
		t.Fatalf("upgraded=%v err=%v n=%d", upgraded, err, len(me.Contacts))
	}
	c := me.Contacts[0]
	if !c.Key.Upgraded() || !bytes.Equal(c.PSK, psk) {
		t.Fatal("contact lost its secret or didn't upgrade")
	}
	// Going back to the legacy key is refused; adding it again is a no-op
	if _, err := me.AddContactNote("Them", them.LegacyPublic()); err == nil {
		t.Fatal("downgraded a contact")
	}
	// Your own keys, in either form
	if err := me.AddContact("me", me.Public()); err == nil {
		t.Fatal("added own key")
	}
	// A different person's key with the same name is a different contact
	other := mustUpgraded(t)
	if err := me.AddContact("Them", other.Public()); err != nil || len(me.Contacts) != 2 {
		t.Fatalf("%v %d", err, len(me.Contacts))
	}
}

func TestIdentityFileFormats(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "id.zeecrypt")
	const pw = "pw"

	// Not upgraded, no new features: exactly the v3.0.0 format
	old, _ := Generate()
	friend, _ := Generate()
	old.AddContact("Friend", friend.Public())
	text := string(old.marshal())
	if !strings.Contains(text, "# format: 1") || strings.Contains(text, "contact2:") || strings.Contains(text, "PQ-1") {
		t.Fatalf("non-upgraded identity isn't format 1:\n%s", text)
	}
	if !strings.Contains(text, "contact: "+friend.Public().String()+" Friend") {
		t.Fatal("legacy contact line changed")
	}

	// Upgraded, with a shared secret and an upgraded contact
	id := mustUpgraded(t)
	them := mustUpgraded(t)
	id.AddContact("Them", them.Public())
	id.AddContact("Legacy", friend.Public())
	psk := NewPSK()
	id.SetPSK(0, psk)
	if err := id.Save(path, pw); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path, pw)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Public().Equal(id.Public()) || !got.Upgraded() || len(got.Contacts) != 2 {
		t.Fatal("identity changed in the round trip")
	}
	if !got.Contacts[0].Key.Equal(them.Public()) || !bytes.Equal(got.Contacts[0].PSK, psk) || got.Contacts[1].PSK != nil || got.Contacts[1].Key.Upgraded() {
		t.Fatal("contacts changed in the round trip")
	}
	// The reloaded identity opens what the original could, and signs the same keys
	vol := encryptTo(t, []byte("x"), id.Public().Recipient(), volume.EncryptOptions{})
	if out, _, err := decryptWith(vol, got); err != nil || string(out) != "x" {
		t.Fatalf("reloaded identity: %v", err)
	}
	// Wrong password
	if _, err := Load(path, "nope"); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("wrong password: %v", err)
	}
	// Upgrading an old identity file and saving keeps its old keys
	oldPath := filepath.Join(dir, "old.zeecrypt")
	if err := old.Save(oldPath, pw); err != nil {
		t.Fatal(err)
	}
	re, _ := Load(oldPath, pw)
	before := re.Public()
	re.Upgrade()
	re.Save(oldPath, pw)
	re2, err := Load(oldPath, pw)
	if err != nil || !re2.LegacyPublic().Equal(before) || !re2.Upgraded() || len(re2.Contacts) != 1 {
		t.Fatalf("upgraded file: %v", err)
	}
}

func TestUnmarshalFormatsAndJunk(t *testing.T) {
	id := mustUpgraded(t)
	good := string(id.marshal())
	// A newer format is refused with a message that says why
	// (format 3 is the CNSA 2.0 format since v4.2, so format 4 is the next unknown one)
	newer := strings.Replace(good, "# format: 2", "# format: 4", 1)
	if _, err := unmarshal([]byte(newer)); !errors.Is(err, ErrNewerFormat) {
		t.Fatalf("format 4: %v", err)
	}
	for name, text := range map[string]string{
		"bad format":     strings.Replace(good, "# format: 2", "# format: x", 1),
		"unknown line":   good + "mystery: 1\n",
		"contact2 first": "contact2: x - y\n",
		"pq key first":   strings.Replace(good, secretHRP+"1", "XX", 1),
		"truncated pq":   good[:strings.Index(good, "ZEECRYPT-SECRET-KEY-PQ-1")+60] + "\n",
		"two pq lines":   good + good[strings.Index(good, "ZEECRYPT-SECRET-KEY-PQ-1"):strings.Index(good, "ZEECRYPT-SECRET-KEY-PQ-1")+50],
	} {
		if _, err := unmarshal([]byte(text)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestSharedSecretFiles(t *testing.T) {
	psk := NewPSK()
	if len(psk) != 32 || bytes.Equal(psk, NewPSK()) {
		t.Fatal("NewPSK")
	}
	got, err := ParsePSK(PSKFileContent(psk))
	if err != nil || !bytes.Equal(got, psk) {
		t.Fatalf("file round trip: %v", err)
	}
	if got, err := ParsePSK(EncodePSK(psk)); err != nil || !bytes.Equal(got, psk) {
		t.Fatalf("string round trip: %v", err)
	}
	typo := []byte(EncodePSK(psk))
	typo[20] ^= 1
	for name, bad := range map[string]string{
		"typo":      string(typo),
		"empty":     "",
		"comments":  "# only a comment\n",
		"wrong hrp": encode("zeecrypt", psk),
		"short":     encode(pskHRP, psk[:16]),
		"huge":      strings.Repeat("a", 5000),
	} {
		if _, err := ParsePSK(bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	id, _ := Generate()
	other, _ := Generate()
	id.AddContact("c", other.Public())
	if err := id.SetPSK(0, psk[:5]); err == nil {
		t.Error("short secret accepted")
	}
	if err := id.SetPSK(3, psk); err == nil {
		t.Error("missing contact accepted")
	}
	id.SetPSK(0, psk)
	psk[0] ^= 0xff // the identity keeps its own copy
	if bytes.Equal(id.Contacts[0].PSK, psk) {
		t.Error("SetPSK kept the caller's slice")
	}
	id.SetPSK(0, nil)
	if id.Contacts[0].PSK != nil {
		t.Error("removing the secret failed")
	}
}

func FuzzParsePublicKey(f *testing.F) {
	id, _ := Generate()
	f.Add(id.Public().String())
	f.Add("zeecryptpq1qqqq")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		p, err := ParsePublicKey(s)
		if err == nil {
			// anything accepted must re-encode to something that parses back equal
			if q, err := ParsePublicKey(p.String()); err != nil || !q.Equal(p) {
				t.Fatalf("accepted key doesn't round trip: %v", err)
			}
		}
	})
}

func FuzzUnmarshalIdentity(f *testing.F) {
	id, _ := Generate()
	f.Add(id.marshal())
	f.Add([]byte("contact2: a b c\n"))
	f.Add([]byte("# format: 99\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<16 {
			return
		}
		unmarshal(data) // must not panic or hang
	})
}

func TestOpenerUsesEveryContactsSecret(t *testing.T) {
	me := mustUpgraded(t)
	a, b := mustUpgraded(t), mustUpgraded(t)
	me.AddContact("a", a.Public())
	me.AddContact("b", b.Public())
	pa, pb := NewPSK(), NewPSK()
	me.SetPSK(0, pa)
	me.SetPSK(1, pb)
	for _, psk := range [][]byte{pa, pb} {
		vol := encryptTo(t, []byte("x"), me.Public().RecipientWithPSK(psk), volume.EncryptOptions{})
		if _, _, err := decryptWith(vol, me); err != nil {
			t.Fatal(err)
		}
	}
	vol := encryptTo(t, []byte("x"), me.Public().RecipientWithPSK(NewPSK()), volume.EncryptOptions{})
	if _, _, err := decryptWith(vol, me); !errors.Is(err, volume.ErrIncorrect) {
		t.Fatalf("unknown secret: %v", err)
	}
}
