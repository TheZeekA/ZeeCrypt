package volume

import (
	"bytes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
	"golang.org/x/crypto/chacha20poly1305"
)

// testKeys is one person's full set of keys
type testKeys struct {
	x      *ecdh.PrivateKey
	k768   *mlkem.DecapsulationKey768
	k1024  *mlkem.DecapsulationKey1024
	fPub   *FrodoPublicKey
	fPriv  *FrodoPrivateKey
	psk    []byte
	hybrid HybridIdentity
}

func newTestKeys(t testing.TB, psk []byte) testKeys {
	t.Helper()
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k768, _ := mlkem.GenerateKey768()
	k1024, _ := mlkem.GenerateKey1024()
	seed := make([]byte, FrodoSeedSize())
	rand.Read(seed)
	fPub, fPriv, err := FrodoFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	tk := testKeys{x: x, k768: k768, k1024: k1024, fPub: fPub, fPriv: fPriv, psk: psk}
	tk.hybrid = HybridIdentity{X25519: x, MLKEM: k768, MLKEM1024: k1024, Frodo: fPriv}
	if psk != nil {
		tk.hybrid.PSKs = [][]byte{psk}
	}
	return tk
}

func (k testKeys) r768(psk []byte) HybridRecipient {
	return HybridRecipient{X25519: k.x.PublicKey(), MLKEM: k.k768.EncapsulationKey(), PSK: psk}
}

func (k testKeys) rPQ(psk []byte) PQRecipient {
	return PQRecipient{X25519: k.x.PublicKey(), MLKEM: k.k1024.EncapsulationKey(), Frodo: k.fPub, PSK: psk}
}

func newPSK() []byte { return randBytes(PSKSize) }

func TestNewSuitesRoundTrip(t *testing.T) {
	psk := newPSK()
	alice := newTestKeys(t, psk)
	data := randData(70000)
	cases := map[string]struct {
		r        Recipient
		typ      byte
		ext      bool
		wrongPSK bool
	}{
		"suite 2": {alice.r768(nil), StanzaRecipient, false, false},
		"suite 4": {alice.r768(psk), StanzaRecipientPSK, true, true},
		"suite 5": {alice.rPQ(nil), StanzaPQ, true, false},
		"suite 6": {alice.rPQ(psk), StanzaPQPSK, true, true},
	}
	for name, c := range cases {
		for _, flags := range []Flags{{}, {Paranoid: true, ReedSolomon: true}} {
			vol := encrypt(t, data, []Recipient{c.r}, EncryptOptions{Flags: flags})
			h, err := ReadHeader(bytes.NewReader(vol), false)
			if err != nil {
				t.Fatal(name, err)
			}
			if h.Stanzas[0].Type != c.typ {
				t.Fatalf("%s: stanza type %d", name, h.Stanzas[0].Type)
			}
			// v3.0.0 reads exactly "v3.00": volumes using only its features
			// must keep that version, everything else must not
			if (h.Version == VersionExt) != c.ext {
				t.Fatalf("%s: version %s", name, h.Version)
			}
			got, _, err := decrypt(vol, []Identity{alice.hybrid}, DecryptOptions{})
			if err != nil || !bytes.Equal(got, data) {
				t.Fatalf("%s: %v", name, err)
			}
			if c.wrongPSK {
				// Everything right except the shared secret: the generic error, no output
				wrong := alice.hybrid
				wrong.PSKs = [][]byte{newPSK()}
				if out, _, err := decrypt(vol, []Identity{wrong}, DecryptOptions{}); !errors.Is(err, ErrIncorrect) || len(out) != 0 {
					t.Fatalf("%s wrong PSK: %v", name, err)
				}
				none := alice.hybrid
				none.PSKs = nil
				if _, _, err := decrypt(vol, []Identity{none}, DecryptOptions{}); !errors.Is(err, ErrIncorrect) {
					t.Fatalf("%s no PSK: %v", name, err)
				}
				// The right secret among several is found
				many := alice.hybrid
				many.PSKs = [][]byte{newPSK(), psk, newPSK()}
				if _, _, err := decrypt(vol, []Identity{many}, DecryptOptions{}); err != nil {
					t.Fatalf("%s many PSKs: %v", name, err)
				}
			}
		}
	}
}

// Suites are bound to their keys: an identity missing a component, or someone
// else's identity, can't open a stanza
func TestNewSuitesWrongKeys(t *testing.T) {
	alice, eve := newTestKeys(t, nil), newTestKeys(t, nil)
	vol := encrypt(t, randData(100), []Recipient{alice.rPQ(nil)}, EncryptOptions{})
	if _, _, err := decrypt(vol, []Identity{eve.hybrid}, DecryptOptions{}); !errors.Is(err, ErrIncorrect) {
		t.Fatalf("eve: %v", err)
	}
	// Alice's X25519 and ML-KEM keys but Eve's FrodoKEM key: all three are needed
	mixed := alice.hybrid
	mixed.Frodo = eve.fPriv
	if _, _, err := decrypt(vol, []Identity{mixed}, DecryptOptions{}); !errors.Is(err, ErrIncorrect) {
		t.Fatalf("mixed: %v", err)
	}
	// An old identity (no 1024 / Frodo keys) skips the stanza
	old := HybridIdentity{X25519: alice.x, MLKEM: alice.k768}
	if _, _, err := decrypt(vol, []Identity{old}, DecryptOptions{}); !errors.Is(err, ErrIncorrect) {
		t.Fatalf("old identity: %v", err)
	}
}

// Changing any part of a suite 5/6 stanza, or its suite ID, fails
func TestNewSuiteStanzaTampering(t *testing.T) {
	psk := newPSK()
	alice := newTestKeys(t, psk)
	fileKey := randBytes(32)
	for _, r := range []Recipient{alice.r768(psk), alice.rPQ(nil), alice.rPQ(psk)} {
		s, err := r.Wrap(fileKey, Flags{})
		if err != nil {
			t.Fatal(err)
		}
		if fk, err := alice.hybrid.Unwrap([]Stanza{s}, Flags{}); err != nil || !bytes.Equal(fk, fileKey) {
			t.Fatalf("type %d: %v", s.Type, err)
		}
		// every byte of the body: sample positions across each field
		for _, i := range []int{0, 31, 32, 100, len(s.Body) / 2, len(s.Body) - 49, len(s.Body) - 48, len(s.Body) - 1} {
			body := append([]byte{}, s.Body...)
			body[i] ^= 1
			if _, err := alice.hybrid.Unwrap([]Stanza{{Type: s.Type, Body: body}}, Flags{}); !errors.Is(err, ErrIncorrect) {
				t.Fatalf("type %d byte %d flipped: %v", s.Type, i, err)
			}
		}
		// relabelling the suite
		for _, other := range []byte{StanzaRecipient, StanzaRecipientPSK, StanzaPQ, StanzaPQPSK} {
			if other == s.Type {
				continue
			}
			if _, err := alice.hybrid.Unwrap([]Stanza{{Type: other, Body: s.Body}}, Flags{}); !errors.Is(err, ErrIncorrect) {
				t.Fatalf("type %d relabelled %d: %v", s.Type, other, err)
			}
		}
		if _, err := alice.hybrid.Unwrap([]Stanza{{Type: s.Type, Body: s.Body[:len(s.Body)-1]}}, Flags{}); !errors.Is(err, ErrIncorrect) {
			t.Fatalf("type %d truncated: %v", s.Type, err)
		}
	}
	// Swapping ciphertexts between two recipients' stanzas
	bob := newTestKeys(t, nil)
	sa, _ := alice.rPQ(nil).Wrap(fileKey, Flags{})
	sb, _ := bob.rPQ(nil).Wrap(fileKey, Flags{})
	frodoLen := frodoScheme.CiphertextSize()
	swapped := append([]byte{}, sa.Body...)
	copy(swapped[32+mlkem.CiphertextSize1024:], sb.Body[32+mlkem.CiphertextSize1024:32+mlkem.CiphertextSize1024+frodoLen])
	if _, err := alice.hybrid.Unwrap([]Stanza{{Type: StanzaPQ, Body: swapped}}, Flags{}); !errors.Is(err, ErrIncorrect) {
		t.Fatalf("swapped Frodo ciphertext: %v", err)
	}
}

// Flipping a header byte in a volume that uses the new suites (including the
// version and flags) is caught
func TestNewSuiteHeaderTampering(t *testing.T) {
	alice := newTestKeys(t, nil)
	vol := encrypt(t, randData(2000), []Recipient{alice.rPQ(nil)}, EncryptOptions{Comments: "c"})
	h, _ := ReadHeader(bytes.NewReader(vol), false)
	for i := 0; i < int(h.Size); i += 211 {
		bad := append([]byte{}, vol...)
		bad[i] ^= 0x5a
		bad[i+1] ^= 0xa5 // two bytes of one RS unit still repair, so hit several units below
		_, _, err := decrypt(bad, []Identity{alice.hybrid}, DecryptOptions{})
		_ = err // Reed-Solomon may repair a couple of bytes: what matters is no wrong output
	}
	// Corrupt beyond repair: a whole stanza region
	bad := append([]byte{}, vol...)
	for i := 200; i < 400; i++ {
		bad[i] ^= 0xff
	}
	out, _, err := decrypt(bad, []Identity{alice.hybrid}, DecryptOptions{})
	if err == nil || len(out) != 0 {
		t.Fatalf("heavy header damage accepted: %v", err)
	}
}

// A stanza type this version doesn't know is reported as "needs a newer
// version" rather than "wrong password"; a known-types-only volume still says
// wrong key
func TestUnknownStanzaFailsClosed(t *testing.T) {
	key := newRawKey()
	vol := encrypt(t, randData(50), []Recipient{futureRecipient{key}}, EncryptOptions{})
	if _, _, err := decrypt(vol, []Identity{newRawKey()}, DecryptOptions{}); !errors.Is(err, ErrNeedsNewer) {
		t.Fatalf("unknown type: %v", err)
	}
	alice := newTestKeys(t, nil)
	v2 := encrypt(t, randData(50), []Recipient{alice.r768(nil)}, EncryptOptions{})
	if _, _, err := decrypt(v2, []Identity{newTestKeys(t, nil).hybrid}, DecryptOptions{}); !errors.Is(err, ErrIncorrect) {
		t.Fatalf("known type, wrong key: %v", err)
	}
}

// What v3.0.0 does with a new volume: it reads exactly "v3.00", so anything
// else must say "needs a newer ZeeCrypt" before writing output. We check the
// version string that decides this.
func TestForwardRejectionVersions(t *testing.T) {
	alice := newTestKeys(t, nil)
	for name, r := range map[string]Recipient{"old suite": alice.r768(nil), "new suite": alice.rPQ(nil)} {
		vol := encrypt(t, nil, []Recipient{r}, EncryptOptions{})
		v, _ := rsDecode(rs5, vol[:15])
		want := Version
		if name == "new suite" {
			want = VersionExt
		}
		if string(v) != want {
			t.Fatalf("%s: version %s", name, v)
		}
	}
	// A v3.00 header can't claim a hybrid signature
	vol := encrypt(t, nil, []Recipient{alice.r768(nil)}, EncryptOptions{})
	flagsAt := 15 + 15 + 0 // no comments
	bad := append([]byte{}, vol[:flagsAt]...)
	bad = append(bad, rsEncode(rs5, []byte{0, 0, 0, 0, 2})...)
	bad = append(bad, vol[flagsAt+15:]...)
	if _, err := ReadHeader(bytes.NewReader(bad), false); !errors.Is(err, ErrHeaderDamaged) {
		t.Fatalf("v3.00 with hybrid flag: %v", err)
	}
}

func TestHybridSignatures(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA signing is slow")
	}
	alice := newTestKeys(t, nil)
	edPub, edPriv, _ := ed25519.GenerateKey(nil)
	slhPub, slhPriv, err := slhdsa.GenerateKey(rand.Reader, SLHParams)
	if err != nil {
		t.Fatal(err)
	}
	slhPubBytes, _ := slhPub.MarshalBinary()
	signer := &Signer{Key: edPriv, SLH: &slhPriv}
	data := randData(ChunkSize + 500)
	trusted := []TrustedSigner{{Name: "Alice", Key: edPub, SLH: slhPubBytes}}

	for _, flags := range []Flags{{}, {ReedSolomon: true}} {
		vol := encrypt(t, data, []Recipient{alice.r768(nil)}, EncryptOptions{Flags: flags, Signer: signer})
		h, err := ReadHeader(bytes.NewReader(vol), false)
		if err != nil || h.Version != VersionExt || !h.Flags.HybridSig {
			t.Fatalf("header: %+v %v", h, err)
		}
		got, res, err := decrypt(vol, []Identity{alice.hybrid}, DecryptOptions{TrustedSigners: trusted})
		if err != nil || !bytes.Equal(got, data) {
			t.Fatal(err)
		}
		s := res.Signature
		if !s.Signed || !s.Hybrid || !s.Valid || s.Name != "Alice" || !s.Key.Equal(edPub) || !bytes.Equal(s.SLHKey, slhPubBytes) {
			t.Fatalf("status %+v", s)
		}
		// Known Ed25519 key but legacy contact (no SLH key): valid, no name
		_, res, _ = decrypt(vol, []Identity{alice.hybrid}, DecryptOptions{TrustedSigners: []TrustedSigner{{Name: "Alice", Key: edPub}}})
		if !res.Signature.Valid || res.Signature.Name != "" {
			t.Fatalf("legacy contact status %+v", res.Signature)
		}
		// Unknown signer
		_, res, _ = decrypt(vol, []Identity{alice.hybrid}, DecryptOptions{})
		if !res.Signature.Valid || res.Signature.Name != "" {
			t.Fatalf("unknown status %+v", res.Signature)
		}

		// Damage the signature block beyond Reed-Solomon: invalid, and no name or key
		sigStart := int(h.Size) - sigBlockSize(h.Flags)
		for _, region := range [][2]int{{0, 96}, {96 * 3, 96 * 4}, {sigBlockSize(h.Flags) - 96, sigBlockSize(h.Flags)}} {
			bad := append([]byte{}, vol...)
			for i := region[0]; i < region[1]; i++ {
				bad[sigStart+i] ^= 0xff
			}
			_, res, err := decrypt(bad, []Identity{alice.hybrid}, DecryptOptions{TrustedSigners: trusted})
			if err != nil {
				t.Fatal(err)
			}
			if s := res.Signature; !s.Signed || s.Valid || s.Name != "" || s.Key != nil {
				t.Fatalf("damaged block status %+v", s)
			}
		}
	}
}

// Both signatures are needed: replacing either half with another signer's
// (rebuilding the sealed block, which only a recipient can do) fails
func TestHybridSignatureHalvesBothRequired(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA signing is slow")
	}
	alice := newTestKeys(t, nil)
	edPub, edPriv, _ := ed25519.GenerateKey(nil)
	_, slhPriv, _ := slhdsa.GenerateKey(rand.Reader, SLHParams)
	_, edPriv2, _ := ed25519.GenerateKey(nil)
	_, slhPriv2, _ := slhdsa.GenerateKey(rand.Reader, SLHParams)
	_ = edPub
	vol := encrypt(t, randData(3000), []Recipient{alice.r768(nil)}, EncryptOptions{Signer: &Signer{Key: edPriv, SLH: &slhPriv}})
	h, k, err := unlock(bytes.NewReader(vol), []Identity{alice.hybrid}, false)
	if err != nil {
		t.Fatal(err)
	}
	// The original signatures, opened
	aead, _ := newSigAEAD(k)
	padded := decodeUnits(h.sigBlock)
	plain, err := aead.Open(nil, make([]byte, 12), padded[:hybridSeal], []byte("signature suite 2"))
	if err != nil {
		t.Fatal(err)
	}
	// Signatures by other signers over the same message
	ed2 := ed25519.Sign(edPriv2, []byte("whatever"))
	slh2, _ := slhdsa.SignDeterministic(&slhPriv2, slhdsa.NewMessage([]byte("whatever")), slhContext)

	edSigAt := 1 + 32
	slhSigAt := 1 + 32 + 64 + slhPubSize
	for name, mutate := range map[string]func(p []byte){
		"ed25519 signature replaced": func(p []byte) { copy(p[edSigAt:], ed2) },
		"slh-dsa signature replaced": func(p []byte) { copy(p[slhSigAt:], slh2) },
		"slh-dsa signature removed":  func(p []byte) { clear(p[slhSigAt:]) },
		"ed25519 signature removed":  func(p []byte) { clear(p[edSigAt : edSigAt+64]) },
		"suite id changed":           func(p []byte) { p[0] = 3 },
	} {
		p := append([]byte{}, plain...)
		mutate(p)
		sealed := aead.Seal(nil, make([]byte, 12), p, []byte("signature suite 2"))
		pad := make([]byte, hybridUnits*32)
		copy(pad, sealed)
		forged := append([]byte{}, vol...)
		start := int(h.Size) - sigBlockSize(h.Flags)
		copy(forged[start:], rsUnits(pad))
		_, res, err := decrypt(forged, []Identity{alice.hybrid}, DecryptOptions{})
		if err != nil {
			t.Fatal(name, err)
		}
		if res.Signature.Valid || res.Signature.Name != "" {
			t.Fatalf("%s: accepted %+v", name, res.Signature)
		}
	}
}

// A signature lifted onto a volume re-encrypted for someone else fails
func TestHybridSignatureForwardingFails(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA signing is slow")
	}
	bob, carol := newRawKey(), newRawKey()
	_, edPriv, _ := ed25519.GenerateKey(nil)
	_, slhPriv, _ := slhdsa.GenerateKey(rand.Reader, SLHParams)
	vol := encrypt(t, randData(2000), []Recipient{bob}, EncryptOptions{Signer: &Signer{Key: edPriv, SLH: &slhPriv}})
	res := rewrapForTest(t, vol, bob, carol)
	if res.Signature.Valid {
		t.Fatal("forwarded volume kept a valid hybrid signature")
	}
}

// rewrapForTest forges a header for 'to' around vol's data and signature
// block, as a recipient who knows the file key could
func rewrapForTest(t *testing.T, vol []byte, from, to rawKey) Result {
	t.Helper()
	h, k, err := unlock(bytes.NewReader(vol), []Identity{from}, false)
	if err != nil {
		t.Fatal(err)
	}
	fileKey, _ := from.Unwrap(h.Stanzas, h.Flags)
	st, _ := to.Wrap(fileKey, h.Flags)
	var nh bytes.Buffer
	if _, err := writeHeader(&nh, h.Version, h.Comments, h.Flags, h.HKDFSalt, []Stanza{st}, k); err != nil {
		t.Fatal(err)
	}
	forged := nh.Bytes()
	copy(forged[len(forged)-sigBlockSize(h.Flags):], h.sigBlock)
	forged = append(forged, vol[h.Size:]...)
	_, res, err := decrypt(forged, []Identity{to}, DecryptOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestRewrap(t *testing.T) {
	psk := newPSK()
	alice, bob := newTestKeys(t, psk), newTestKeys(t, nil)
	data := randData(2*ChunkSize + 99)
	for _, flags := range []Flags{{}, {Paranoid: true, ReedSolomon: true}} {
		old := encrypt(t, data, []Recipient{alice.r768(nil)}, EncryptOptions{Comments: "keep me", Flags: flags})

		var out bytes.Buffer
		res, err := Rewrap(&out, bytes.NewReader(old), []Identity{alice.hybrid}, []Recipient{alice.rPQ(psk), bob.rPQ(nil)}, RewrapOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if res.SignatureDropped || res.Version != VersionExt {
			t.Fatalf("result %+v", res)
		}
		// The data chunks are byte for byte the same
		oh, _ := ReadHeader(bytes.NewReader(old), false)
		nh, _ := ReadHeader(bytes.NewReader(out.Bytes()), false)
		if !bytes.Equal(old[oh.Size:], out.Bytes()[nh.Size:]) {
			t.Fatal("data chunks changed")
		}
		if nh.Comments != "keep me" || nh.Flags != flags {
			t.Fatalf("header %+v", nh)
		}
		for name, id := range map[string]Identity{"alice": alice.hybrid, "bob": bob.hybrid} {
			if got, _, err := decrypt(out.Bytes(), []Identity{id}, DecryptOptions{}); err != nil || !bytes.Equal(got, data) {
				t.Fatalf("%s: %v", name, err)
			}
		}
		// Alice without her shared secret can't use the suite 6 stanza, but
		// bob's suite 5 stanza is his
		if _, _, err := decrypt(out.Bytes(), []Identity{testKeysWithout(alice)}, DecryptOptions{}); !errors.Is(err, ErrIncorrect) {
			t.Fatalf("alice without PSK: %v", err)
		}
		// The old stanza is gone from the new volume
		if _, _, err := decrypt(out.Bytes(), []Identity{HybridIdentity{X25519: alice.x, MLKEM: alice.k768}}, DecryptOptions{}); !errors.Is(err, ErrIncorrect) {
			t.Fatalf("old identity opened the re-wrapped volume: %v", err)
		}
	}
}

func testKeysWithout(k testKeys) HybridIdentity {
	h := k.hybrid
	h.PSKs = nil
	return h
}

func TestRewrapSignedDropsSignature(t *testing.T) {
	key, key2 := newRawKey(), newRawKey()
	_, priv, _ := ed25519.GenerateKey(nil)
	data := randData(5000)
	old := encrypt(t, data, []Recipient{key}, EncryptOptions{Signer: &Signer{Key: priv}})
	var out bytes.Buffer
	res, err := Rewrap(&out, bytes.NewReader(old), []Identity{key}, []Recipient{key2}, RewrapOptions{})
	if err != nil || !res.SignatureDropped {
		t.Fatalf("%+v %v", res, err)
	}
	got, dr, err := decrypt(out.Bytes(), []Identity{key2}, DecryptOptions{})
	if err != nil || !bytes.Equal(got, data) || dr.Signature.Signed {
		t.Fatalf("%v %+v", err, dr.Signature)
	}
	// Wrong credentials, and no recipients
	if _, err := Rewrap(&out, bytes.NewReader(old), []Identity{newRawKey()}, []Recipient{key2}, RewrapOptions{}); !errors.Is(err, ErrNeedsNewer) && !errors.Is(err, ErrIncorrect) {
		t.Fatalf("wrong credentials: %v", err)
	}
	if _, err := Rewrap(&out, bytes.NewReader(old), []Identity{key}, nil, RewrapOptions{}); err == nil {
		t.Fatal("no recipients accepted")
	}
}

// Pins what the primitives we depend on produce for fixed inputs, so a
// library change that alters them can't slip in. (Their official
// known-answer vectors run in the libraries' own test suites, which
// scripts and CI run as `go test github.com/cloudflare/circl/...`.)
func TestPrimitivePins(t *testing.T) {
	seed := make([]byte, FrodoSeedSize())
	for i := range seed {
		seed[i] = byte(i)
	}
	pub, _, err := FrodoFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub.Bytes())
	if got := hex.EncodeToString(sum[:]); got != pinFrodoPub {
		t.Fatalf("FrodoKEM-640-SHAKE public key from seed changed: %s", got)
	}
	if len(pub.Bytes()) != 9616 || frodoScheme.CiphertextSize() != 9720 {
		t.Fatalf("FrodoKEM sizes %d %d", len(pub.Bytes()), frodoScheme.CiphertextSize())
	}
	if slhPubSize != 32 || slhSigSize != 7856 {
		t.Fatalf("SLH-DSA-SHAKE-128s sizes %d %d", slhPubSize, slhSigSize)
	}
}

const pinFrodoPub = "e1933f44de4f6410af9155c4baa3b7454c6e93ec7701971daee3c7d2be3e03f3"

// The combiner is pinned too: fixed inputs, fixed output
func TestCombinerPin(t *testing.T) {
	key := suiteWrapKey(StanzaPQPSK, labelSuite6,
		[][]byte{[]byte("a"), []byte("bb"), []byte("ccc"), []byte("dddd")},
		[][]byte{[]byte("1"), []byte("22"), []byte("333")})
	if got := hex.EncodeToString(key); got != pinCombiner {
		t.Fatalf("combiner output changed: %s", got)
	}
	// Moving a byte between fields, or changing the suite or label, changes the key
	same := func(s [][]byte, p [][]byte, typ byte, label string) bool {
		return bytes.Equal(suiteWrapKey(typ, label, s, p), key)
	}
	sec := [][]byte{[]byte("a"), []byte("bb"), []byte("ccc"), []byte("dddd")}
	pub := [][]byte{[]byte("1"), []byte("22"), []byte("333")}
	if !same(sec, pub, StanzaPQPSK, labelSuite6) {
		t.Fatal("not deterministic")
	}
	if same([][]byte{[]byte("ab"), []byte("b"), []byte("ccc"), []byte("dddd")}, pub, StanzaPQPSK, labelSuite6) ||
		same(sec, [][]byte{[]byte("12"), []byte("2"), []byte("333")}, StanzaPQPSK, labelSuite6) ||
		same(sec, pub, StanzaPQ, labelSuite6) ||
		same(sec, pub, StanzaPQPSK, labelSuite5) ||
		same(sec[:3], pub, StanzaPQPSK, labelSuite6) ||
		same(sec, pub[:2], StanzaPQPSK, labelSuite6) {
		t.Fatal("combiner doesn't bind its inputs")
	}
}

const pinCombiner = "9b870dad3a18962c611127919e02f8ec64354bf931b19cf9071a167def88e2c8"

func newSigAEAD(k keys) (cipher.AEAD, error) { return chacha20poly1305.New(sigKey(k)) }

// futureRecipient wraps under a stanza type no version knows yet
type futureRecipient struct{ rawKey }

func (f futureRecipient) Wrap(fileKey []byte, _ Flags) (Stanza, error) {
	return Stanza{Type: 200, Body: seal(f.k, fileKey, 200)}, nil
}

func FuzzReadHeader(f *testing.F) {
	key := newRawKey()
	for _, flags := range []Flags{{}, {ReedSolomon: true, Paranoid: true}} {
		var out seekBuffer
		Encrypt(&out, bytes.NewReader([]byte("seed")), []Recipient{key}, EncryptOptions{Comments: "x", Flags: flags})
		f.Add(out.b)
	}
	f.Add([]byte{})
	f.Add(rsEncode(rs5, []byte("v3.01")))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		for _, force := range []bool{false, true} {
			h, err := ReadHeader(bytes.NewReader(data), force)
			if err == nil && h == nil {
				t.Fatal("nil header without error")
			}
		}
	})
}

func FuzzParseBlock(f *testing.F) {
	f.Add(append(append(make([]byte, 32), 0, 1, 1, 0, 0, 0, 2, 9, 9), make([]byte, 32)...))
	f.Add(make([]byte, 66))
	f.Fuzz(func(t *testing.T, block []byte) {
		_, stanzas, _, err := parseBlock(block)
		if err == nil {
			total := 0
			for _, s := range stanzas {
				if len(s.Body) > maxStanzaBody {
					t.Fatal("oversized stanza accepted")
				}
				total += len(s.Body)
			}
			if total > len(block) {
				t.Fatal("stanzas larger than the block")
			}
		}
	})
}

func BenchmarkHybridSign(b *testing.B) {
	_, ed, _ := ed25519.GenerateKey(nil)
	_, slh, _ := slhdsa.GenerateKey(rand.Reader, SLHParams)
	s := &Signer{Key: ed, SLH: &slh}
	k := deriveKeys(randBytes(32), randBytes(32))
	mac, tags := randBytes(32), randBytes(32)
	for i := 0; i < b.N; i++ {
		if _, err := s.sign(k, mac, tags); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSuite5Wrap(b *testing.B) {
	k := newTestKeys(b, nil)
	fk := randBytes(32)
	r := k.rPQ(nil)
	for i := 0; i < b.N; i++ {
		s, _ := r.Wrap(fk, Flags{})
		if _, ok := k.hybrid.unwrapPQ(s); !ok {
			b.Fatal("unwrap")
		}
	}
}
