package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ZeeCrypt/keys"
	"ZeeCrypt/volume"
)

func upgradedIdentity(t *testing.T) *keys.Identity {
	t.Helper()
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := id.Upgrade(); err != nil {
		t.Fatal(err)
	}
	return id
}

// End to end through work(): upgraded keys, a shared secret and a hybrid signature
func TestEncryptWithSharedSecretAndHybridSignature(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "f.bin")
	data := randBytes(t, 20000)
	writeFile(t, in, data)

	alice, bob := upgradedIdentity(t), upgradedIdentity(t)
	psk := keys.NewPSK()
	useIdentity(alice, "", "")
	t.Cleanup(func() { closeIdentity(); extraRecipients = nil })
	if err := alice.AddContact("Bob", bob.Public()); err != nil {
		t.Fatal(err)
	}
	alice.SetPSK(0, psk)
	contactSelected = []bool{true}
	encryptToSelf = false
	signVolumes = true

	vol, st := encrypt(t, []string{in}, "", nil, nil)
	mustStatus(t, st, "Completed")
	os.Remove(in)

	h := readHeaderOf(t, vol)
	if len(h.Stanzas) != 1 || h.Stanzas[0].Type != volume.StanzaPQPSK || h.Version != volume.VersionExt || !h.Flags.HybridSig {
		t.Fatalf("header: version %s stanzas %+v flags %+v", h.Version, h.Stanzas, h.Flags)
	}

	// Bob with the secret and Alice as a contact: opened, signed by Alice
	bob.AddContact("Alice", alice.Public())
	bob.SetPSK(0, psk)
	useIdentity(bob, "", "")
	out, st := decrypt(t, vol, "", nil, nil)
	mustStatus(t, st, "signed by Alice")
	if strings.Contains(st, "legacy") {
		t.Fatalf("hybrid signature reported as legacy: %q", st)
	}
	mustContent(t, out, data)
	os.Remove(out)

	// Bob without the secret: the generic wrong-key message, and no output
	bob.SetPSK(0, nil)
	_, st = decrypt(t, vol, "", nil, nil)
	mustStatus(t, st, "can't open this volume")
	mustOnly(t, dir, "f.bin.zee")
}

func readHeaderOf(t *testing.T, path string) *volume.Header {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h, err := volume.ReadHeader(f, false)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// A volume using only v3.0.0 features is still written as v3.00, so v3.0.0 opens it
func TestLegacyKeysStillWriteV300(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "f.bin")
	writeFile(t, in, []byte("x"))
	withIdentity(t)
	signVolumes = false
	vol, st := encrypt(t, []string{in}, "", nil, nil)
	mustStatus(t, st, "Completed")
	if h := readHeaderOf(t, vol); h.Version != volume.Version || h.Stanzas[0].Type != volume.StanzaRecipient {
		t.Fatalf("version %s type %d", h.Version, h.Stanzas[0].Type)
	}
}

func TestRewrapFile(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "f.bin")
	data := randBytes(t, 50000)
	writeFile(t, in, data)

	alice := withIdentity(t)
	vol, st := encrypt(t, []string{in}, "", nil, nil)
	mustStatus(t, st, "Completed")
	os.Remove(in)
	orig, _ := os.ReadFile(vol)

	bob := upgradedIdentity(t)
	newVol := filepath.Join(dir, "moved.zee")
	res, err := rewrapFile(vol, newVol, []volume.Identity{alice.Opener()}, []volume.Recipient{bob.Public().Recipient()})
	if err != nil || res.SignatureDropped || res.Version != volume.VersionExt {
		t.Fatalf("%+v %v", res, err)
	}
	// The original is untouched and nothing else was left behind
	if now, _ := os.ReadFile(vol); !bytes.Equal(now, orig) {
		t.Fatal("original changed")
	}
	mustOnly(t, dir, "f.bin.zee", "moved.zee")

	useIdentity(bob, "", "")
	out, st := decrypt(t, newVol, "", nil, nil)
	mustStatus(t, st, "Completed")
	mustContent(t, out, data)
	os.Remove(out)
	// Alice no longer can
	useIdentity(alice, "", "")
	_, st = decrypt(t, newVol, "", nil, nil)
	mustStatus(t, st, "can't open this volume")

	// Refusals leave nothing behind
	if _, err := rewrapFile(vol, vol, []volume.Identity{alice.Opener()}, []volume.Recipient{bob.Public().Recipient()}); err == nil {
		t.Fatal("re-wrapped over the original")
	}
	if _, err := rewrapFile(vol, filepath.Join(dir, "x.zee"), []volume.Identity{bob.Opener()}, []volume.Recipient{bob.Public().Recipient()}); err == nil {
		t.Fatal("wrong identity accepted")
	}
	if _, err := rewrapFile(vol+".0", filepath.Join(dir, "y.zee"), nil, nil); err == nil {
		t.Fatal("split chunk accepted")
	}
	notVol := filepath.Join(dir, "plain.txt")
	writeFile(t, notVol, []byte("not a volume, but long enough to be read as one header? no"))
	if _, err := rewrapFile(notVol, filepath.Join(dir, "z.zee"), nil, nil); err == nil {
		t.Fatal("non-volume accepted")
	}
	// A leftover temp file from any of those would show here
	for _, n := range listDir(t, dir) {
		if strings.HasPrefix(n, ".zeecrypt-rewrap-") {
			t.Fatalf("leftover %s", n)
		}
	}
}

func TestSharedSecretFile(t *testing.T) {
	dir := t.TempDir()
	psk := keys.NewPSK()
	p := filepath.Join(dir, "bob.zeesecret")
	if err := writePSKFile(p, psk); err != nil {
		t.Fatal(err)
	}
	got, err := readPSKFile(p)
	if err != nil || !bytes.Equal(got, psk) {
		t.Fatalf("round trip: %v", err)
	}
	writeFile(t, p, []byte("not a secret"))
	if _, err := readPSKFile(p); err == nil {
		t.Fatal("junk accepted")
	}
	if _, err := readPSKFile(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestChosenRecipientsUseSecretsAndStrongestSuite(t *testing.T) {
	setup()
	me := upgradedIdentity(t)
	useIdentity(me, "", "")
	t.Cleanup(func() { closeIdentity(); extraRecipients = nil })
	legacy, _ := keys.Generate()
	up := upgradedIdentity(t)
	me.AddContact("Legacy", legacy.Public())
	me.AddContact("Up", up.Public())
	me.SetPSK(1, keys.NewPSK())
	contactSelected = []bool{true, true}
	encryptToSelf = true

	fileKey := make([]byte, 32)
	var types []byte
	for _, r := range chosenRecipients() {
		s, err := r.Wrap(fileKey, volume.Flags{})
		if err != nil {
			t.Fatal(err)
		}
		types = append(types, s.Type)
	}
	want := []byte{volume.StanzaPQ, volume.StanzaRecipient, volume.StanzaPQPSK}
	if !bytes.Equal(types, want) {
		t.Fatalf("stanza types %v, want %v", types, want)
	}
}

// Suite 5 headers are tens of kilobytes (about 34 KB per recipient after
// Reed-Solomon, plus a 24 KB hybrid signature block): they must survive split
// volumes whose chunks are smaller than the header, and Reed-Solomon repair
// of header damage inside one chunk
func TestLargeHeaderSplitAndRepair(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "f.bin")
	data := randBytes(t, 30000)
	writeFile(t, in, data)

	alice, bob := upgradedIdentity(t), upgradedIdentity(t)
	useIdentity(alice, "", "")
	t.Cleanup(func() { closeIdentity(); extraRecipients = nil })
	alice.AddContact("Bob", bob.Public())
	alice.AddContact("Carol", upgradedIdentity(t).Public())
	contactSelected = []bool{true, true}
	encryptToSelf = false
	signVolumes = true

	vol, st := encrypt(t, []string{in}, "", nil, func() { reedsolo = true; split = true; splitSize = "2"; splitSelected = 0 })
	mustStatus(t, st, "Completed")
	os.Remove(in)
	chunks, _ := filepath.Glob(vol + ".*")
	if len(chunks) < 30 {
		t.Fatalf("only %d chunks: the header should span many 2 KiB chunks", len(chunks))
	}
	// One damaged byte in a header chunk, one in a data chunk
	flipByte(t, vol+".3", 100)
	flipByte(t, vol+".40", 700)

	bob.AddContact("Alice", alice.Public())
	useIdentity(bob, "", "")
	out, st := decrypt(t, vol+".2", "", nil, nil)
	mustStatus(t, st, "signed by Alice")
	mustContent(t, out, data)
}
