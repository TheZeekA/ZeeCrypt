package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"ZeeCrypt/volume"
)

// fakeSecurityKey stands in for a FIDO2 key with hmac-secret
type fakeSecurityKey struct {
	creds     map[string][]byte
	cancelled bool
}

func (k *fakeSecurityKey) Register(exclude [][]byte) ([]byte, error) {
	if k.cancelled {
		return nil, errors.New("cancelled at the security key prompt")
	}
	for _, id := range exclude {
		if _, ok := k.creds[string(id)]; ok {
			return nil, volume.ErrSameKey
		}
	}
	id := make([]byte, 16)
	rand.Read(id)
	k.creds[string(id)] = []byte("credential secret " + string(id))
	return id, nil
}

func (k *fakeSecurityKey) Secret(ids [][]byte, salt []byte) ([]byte, []byte, error) {
	if k.cancelled {
		return nil, nil, errors.New("cancelled at the security key prompt")
	}
	for _, id := range ids {
		if cr, ok := k.creds[string(id)]; ok {
			m := hmac.New(sha256.New, cr)
			m.Write(salt)
			return id, m.Sum(nil), nil
		}
	}
	return nil, nil, volume.ErrNoMatchingKey
}

func useFakeSecurityKey(t *testing.T) *fakeSecurityKey {
	k := &fakeSecurityKey{creds: map[string][]byte{}}
	testSecurityKey = k
	backupSecurityKey = false // these tests use one key; the backup ones turn it on
	t.Cleanup(func() { testSecurityKey, testBackupKey = nil, nil; useSecurityKey = false; backupSecurityKey = true })
	return k
}

func TestSecurityKeyRoundTrip(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "f.bin")
	data := randBytes(t, 5000)
	writeFile(t, in, data)
	key := useFakeSecurityKey(t)

	vol, st := encrypt(t, []string{in}, "pw", nil, func() { useSecurityKey = true })
	mustStatus(t, st, "Completed")
	useSecurityKey = false
	os.Remove(in)

	setup()
	onDrop([]string{vol})
	waitScan()
	if !volumeHasFIDO2 || publicKeysLabel() != "Password + security key" {
		t.Fatalf("preview: fido2=%v label=%q", volumeHasFIDO2, publicKeysLabel())
	}

	out, st := decrypt(t, vol, "pw", nil, nil)
	mustStatus(t, st, "Completed")
	mustContent(t, out, data)
	os.Remove(out)

	_, st = decrypt(t, vol, "wrong", nil, nil)
	mustStatus(t, st, "incorrect")

	key.cancelled = true
	_, st = decrypt(t, vol, "pw", nil, nil)
	mustStatus(t, st, "Cancelled at the security key prompt")
	key.cancelled = false

	useFakeSecurityKey(t) // a different key
	_, st = decrypt(t, vol, "pw", nil, nil)
	mustStatus(t, st, "The security key did not respond, was cancelled, or is not the right key")
	mustOnly(t, dir, "f.bin.pcv")
}

func TestSecurityKeyNeedsPassword(t *testing.T) {
	setup()
	dir := t.TempDir()
	in := filepath.Join(dir, "f.bin")
	writeFile(t, in, []byte("x"))
	withIdentity(t)
	useFakeSecurityKey(t)
	onDrop([]string{in})
	waitScan()
	useSecurityKey = true // encrypting to yourself, but no password
	onClickStartButton()
	mustStatus(t, mainStatus, "used together with a password")
	if showProgress || working {
		t.Fatal("started anyway")
	}
}

// A security key can be combined with deniability: the deniability layer
// uses the password, which the user has
func TestSecurityKeyWithDeniability(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "f.bin")
	data := randBytes(t, 3000)
	writeFile(t, in, data)
	useFakeSecurityKey(t)
	vol, st := encrypt(t, []string{in}, "pw", nil, func() { useSecurityKey = true; deniability = true })
	mustStatus(t, st, "Completed")
	useSecurityKey = false
	os.Remove(in)
	out, st := decrypt(t, vol, "pw", nil, nil)
	mustStatus(t, st, "Completed")
	mustContent(t, out, data)
}

func TestSecurityKeyRecipients(t *testing.T) {
	useFakeSecurityKey(t)
	password = "pw"
	defer func() { password = "" }()
	if n := len(securityKeyRecipients(nil, false)); n != 1 {
		t.Fatalf("without a backup: %d recipients, want 1", n)
	}
	if n := len(securityKeyRecipients(nil, true)); n != 2 {
		t.Fatalf("with a backup: %d recipients, want 2", n)
	}
	// With a security key chosen there is no password-only stanza at all
	useSecurityKey, backupSecurityKey = true, true
	rs := v3Recipients(nil)
	if len(rs) != 2 {
		t.Fatalf("v3Recipients gave %d recipients, want the 2 security-key ones", len(rs))
	}
	for _, r := range rs {
		if _, ok := r.(volume.FIDO2Password); !ok {
			t.Fatalf("recipient %T is not a security-key recipient", r)
		}
	}
}

// A main key and a backup key: either, with the password, opens the file; a
// third key does not
func TestBackupSecurityKey(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "f.bin")
	data := randBytes(t, 4000)
	writeFile(t, in, data)
	keyA := useFakeSecurityKey(t)
	keyB := &fakeSecurityKey{creds: map[string][]byte{}}
	testBackupKey = keyB

	vol, st := encrypt(t, []string{in}, "pw", nil, func() { useSecurityKey, backupSecurityKey = true, true })
	mustStatus(t, st, "Completed")
	useSecurityKey = false
	os.Remove(in)

	f, err := os.Open(vol)
	if err != nil {
		t.Fatal(err)
	}
	h, err := volume.ReadHeader(f, true)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	fido2, other := 0, 0
	for _, s := range h.Stanzas {
		if s.Type == volume.StanzaFIDO2 {
			fido2++
		} else {
			other++
		}
	}
	if fido2 != 2 || other != 0 {
		t.Fatalf("stanzas: %d security-key, %d other; want 2 and 0", fido2, other)
	}

	setup()
	onDrop([]string{vol})
	waitScan()
	if volumeFIDO2Keys != 2 {
		t.Fatalf("the window sees %d security keys, want 2", volumeFIDO2Keys)
	}

	for name, key := range map[string]*fakeSecurityKey{"main": keyA, "backup": keyB} {
		testSecurityKey = key
		out, st := decrypt(t, vol, "pw", nil, nil)
		mustStatus(t, st, "Completed")
		mustContent(t, out, data)
		os.Remove(out)
		_ = name
	}

	testSecurityKey = &fakeSecurityKey{creds: map[string][]byte{}} // a third key
	_, st = decrypt(t, vol, "pw", nil, nil)
	mustStatus(t, st, "The security key did not respond, was cancelled, or is not the right key")
	testSecurityKey = keyB
	_, st = decrypt(t, vol, "wrong", nil, nil)
	mustStatus(t, st, "incorrect")
}

// The backup can't be the main key again
func TestBackupSecurityKeyRefusesTheSameKey(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "f.bin")
	writeFile(t, in, []byte("x"))
	useFakeSecurityKey(t) // main and backup are the same device
	_, st := encrypt(t, []string{in}, "pw", nil, func() { useSecurityKey, backupSecurityKey = true, true })
	mustStatus(t, st, "same security key")
	mustOnly(t, dir, "f.bin")
}

// "Add a backup key to a file": a file locked with one key is re-wrapped to a
// main and a backup key, and the backup (or the main key) then opens it
func TestAddBackupKeyToExistingFile(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "f.bin")
	data := randBytes(t, 3000)
	writeFile(t, in, data)
	keyA := useFakeSecurityKey(t)
	keyB := &fakeSecurityKey{creds: map[string][]byte{}}

	vol, st := encrypt(t, []string{in}, "pw", nil, func() { useSecurityKey = true })
	mustStatus(t, st, "Completed")
	useSecurityKey = false
	os.Remove(in)

	testBackupKey = keyB
	var registered [][]byte
	ids := []volume.Identity{volume.FIDO2Password{Password: []byte("pw"), Device: securityKeyFor(0)}}
	recips := []volume.Recipient{
		volume.FIDO2Password{Password: []byte("pw"), Device: securityKeyFor(0), Registered: &registered},
		volume.FIDO2Password{Password: []byte("pw"), Device: securityKeyFor(1), Registered: &registered},
	}
	out := filepath.Join(dir, "f.backup.pcv")
	if _, err := rewrapFile(vol, out, ids, recips); err != nil {
		t.Fatal(err)
	}

	for _, key := range []*fakeSecurityKey{keyA, keyB} {
		testSecurityKey = key
		o, st := decrypt(t, out, "pw", nil, nil)
		mustStatus(t, st, "Completed")
		mustContent(t, o, data)
		os.Remove(o)
	}

	// The same key again is refused, and nothing is written
	testBackupKey = keyA
	registered = nil
	out2 := filepath.Join(dir, "same.pcv")
	if _, err := rewrapFile(vol, out2, ids, []volume.Recipient{
		volume.FIDO2Password{Password: []byte("pw"), Device: keyA, Registered: &registered},
		volume.FIDO2Password{Password: []byte("pw"), Device: keyA, Registered: &registered},
	}); !errors.Is(err, volume.ErrSameKey) {
		t.Fatalf("same key twice: %v", err)
	}
	if _, err := os.Stat(out2); err == nil {
		t.Fatal("a file was written for the refused re-wrap")
	}
}
