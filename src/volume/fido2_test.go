package volume

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"testing"
)

// fakeKey behaves like a FIDO2 key with hmac-secret: a per-credential
// secret, HMAC'd with the salt
type fakeKey struct {
	creds   map[string][]byte
	touches int
}

func newFakeKey() *fakeKey { return &fakeKey{creds: map[string][]byte{}} }

func (k *fakeKey) Register(exclude [][]byte) ([]byte, error) {
	k.touches++
	for _, id := range exclude {
		if _, ok := k.creds[string(id)]; ok {
			return nil, ErrSameKey
		}
	}
	id := randBytes(64)
	k.creds[string(id)] = randBytes(32)
	return id, nil
}

func (k *fakeKey) Secret(ids [][]byte, salt []byte) ([]byte, []byte, error) {
	k.touches++
	for _, id := range ids {
		if cr, ok := k.creds[string(id)]; ok {
			m := hmac.New(sha256.New, cr)
			m.Write(salt)
			return id, m.Sum(nil), nil
		}
	}
	return nil, nil, ErrNoMatchingKey
}

func TestFIDO2(t *testing.T) {
	if testing.Short() {
		t.Skip("Argon2 with 1 GiB")
	}
	key := newFakeKey()
	pw := FIDO2Password{Password: []byte("pw"), Device: key}
	data := randData(3000)
	vol := encrypt(t, data, []Recipient{pw}, EncryptOptions{})
	if key.touches != 2 {
		t.Fatalf("encrypting took %d touches, want 2 (register + secret)", key.touches)
	}

	got, _, err := decrypt(vol, []Identity{pw}, DecryptOptions{})
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("decrypt: %v", err)
	}

	// The password alone (as a plain password stanza) opens nothing
	if _, _, err := decrypt(vol, []Identity{Password{Password: []byte("pw")}}, DecryptOptions{}); !errors.Is(err, ErrIncorrect) {
		t.Fatalf("password only: %v", err)
	}
	// Right key, wrong password
	if _, _, err := decrypt(vol, []Identity{FIDO2Password{Password: []byte("nope"), Device: key}}, DecryptOptions{}); !errors.Is(err, ErrIncorrect) {
		t.Fatalf("wrong password: %v", err)
	}
	// Right password, another security key
	if _, _, err := decrypt(vol, []Identity{FIDO2Password{Password: []byte("pw"), Device: newFakeKey()}}, DecryptOptions{}); !errors.Is(err, ErrNoMatchingKey) {
		t.Fatalf("other key: %v", err)
	}
}

func TestFIDO2StanzaParsing(t *testing.T) {
	good := append(append(make([]byte, 48), 0, 3), append([]byte{1, 2, 3}, make([]byte, 48)...)...)
	if f, ok := parseFIDO2(good); !ok || !bytes.Equal(f.credID, []byte{1, 2, 3}) {
		t.Fatal("valid stanza rejected")
	}
	for _, bad := range [][]byte{nil, good[:60], append(good, 0), append(append(make([]byte, 48), 0, 0), make([]byte, 48)...)} {
		if _, ok := parseFIDO2(bad); ok {
			t.Errorf("malformed stanza (%d bytes) accepted", len(bad))
		}
	}
	if !FIDO2Stanzas([]Stanza{{Type: StanzaPassword}, {Type: StanzaFIDO2}}) || FIDO2Stanzas([]Stanza{{Type: StanzaPassword}}) {
		t.Fatal("FIDO2Stanzas")
	}
}

// A main key and a backup key: two stanzas that wrap the same file key, so
// either key (with the password) opens the volume
func TestFIDO2BackupKey(t *testing.T) {
	if testing.Short() {
		t.Skip("Argon2 with 1 GiB")
	}
	keyA, keyB := newFakeKey(), newFakeKey()
	var registered [][]byte
	var stages []string
	notify := func(s string) { stages = append(stages, s) }
	recips := []Recipient{
		FIDO2Password{Password: []byte("pw"), Device: keyA, Registered: &registered, Notify: notify},
		FIDO2Password{Password: []byte("pw"), Device: keyB, Registered: &registered, Notify: notify},
	}
	data := randData(3000)
	vol := encrypt(t, data, recips, EncryptOptions{})

	if keyA.touches != 2 || keyB.touches != 2 {
		t.Fatalf("touches: main %d, backup %d, want 2 each", keyA.touches, keyB.touches)
	}
	if len(registered) != 2 {
		t.Fatalf("registered %d credentials, want 2", len(registered))
	}
	want := []string{FIDO2StageRegister, FIDO2StageSecret, FIDO2StageRegister, FIDO2StageSecret}
	if len(stages) != 4 || stages[0] != want[0] || stages[1] != want[1] || stages[2] != want[2] || stages[3] != want[3] {
		t.Fatalf("stages = %v", stages)
	}

	// Exactly two security-key stanzas and nothing a password alone could open
	h, err := ReadHeader(bytes.NewReader(vol), false)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, s := range h.Stanzas {
		if s.Type != StanzaFIDO2 {
			t.Fatalf("unexpected stanza type %d", s.Type)
		}
		n++
	}
	if n != 2 {
		t.Fatalf("%d stanzas, want 2", n)
	}

	for name, key := range map[string]*fakeKey{"main": keyA, "backup": keyB} {
		got, _, err := decrypt(vol, []Identity{FIDO2Password{Password: []byte("pw"), Device: key}}, DecryptOptions{})
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%s key: %v", name, err)
		}
	}
	if _, _, err := decrypt(vol, []Identity{FIDO2Password{Password: []byte("pw"), Device: newFakeKey()}}, DecryptOptions{}); !errors.Is(err, ErrNoMatchingKey) {
		t.Fatalf("a third key: %v", err)
	}
	if _, _, err := decrypt(vol, []Identity{FIDO2Password{Password: []byte("nope"), Device: keyB}}, DecryptOptions{}); !errors.Is(err, ErrIncorrect) {
		t.Fatalf("wrong password with the backup key: %v", err)
	}
	if _, _, err := decrypt(vol, []Identity{Password{Password: []byte("pw")}}, DecryptOptions{}); !errors.Is(err, ErrIncorrect) {
		t.Fatalf("password alone: %v", err)
	}
}

// Registering the same physical key twice is refused, not silently accepted
func TestFIDO2SameKeyRefused(t *testing.T) {
	if testing.Short() {
		t.Skip("Argon2 with 1 GiB")
	}
	key := newFakeKey()
	var registered [][]byte
	recips := []Recipient{
		FIDO2Password{Password: []byte("pw"), Device: key, Registered: &registered},
		FIDO2Password{Password: []byte("pw"), Device: key, Registered: &registered},
	}
	var out seekBuffer
	if err := Encrypt(&out, bytes.NewReader(randData(100)), recips, EncryptOptions{}); !errors.Is(err, ErrSameKey) {
		t.Fatalf("same key twice: %v", err)
	}
}

// A file locked with one key gets a backup key without re-encrypting its data
func TestFIDO2RewrapToTwoKeys(t *testing.T) {
	if testing.Short() {
		t.Skip("Argon2 with 1 GiB")
	}
	keyA, keyB := newFakeKey(), newFakeKey()
	data := randData(5000)
	vol := encrypt(t, data, []Recipient{FIDO2Password{Password: []byte("pw"), Device: keyA}}, EncryptOptions{})

	var registered [][]byte
	var out bytes.Buffer
	res, err := Rewrap(&out, bytes.NewReader(vol), []Identity{FIDO2Password{Password: []byte("pw"), Device: keyA}}, []Recipient{
		FIDO2Password{Password: []byte("pw"), Device: keyA, Registered: &registered},
		FIDO2Password{Password: []byte("pw"), Device: keyB, Registered: &registered},
	}, RewrapOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Version != "v3.00" {
		t.Fatalf("version %q: security-key volumes stay v3.00", res.Version)
	}
	for name, key := range map[string]*fakeKey{"main": keyA, "backup": keyB} {
		got, _, err := decrypt(out.Bytes(), []Identity{FIDO2Password{Password: []byte("pw"), Device: key}}, DecryptOptions{})
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%s key after re-wrap: %v", name, err)
		}
	}
}
