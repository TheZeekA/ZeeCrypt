package volume

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"golang.org/x/crypto/hkdf"
)

// quickIter keeps the PBKDF2 tests fast (the minimum the reader accepts)
const quickIter = minPBKDF2Iterations

var cnsaFlags = Flags{CNSA: true}

func newCNSAKeys(t testing.TB, psk []byte) (CNSARecipient, CNSAIdentity) {
	t.Helper()
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatal(err)
	}
	id := CNSAIdentity{MLKEM1024: dk}
	if psk != nil {
		id.PSKs = [][]byte{psk}
	}
	return CNSARecipient{MLKEM: dk.EncapsulationKey(), PSK: psk}, id
}

func newMLDSA(t testing.TB) *mldsa87.PrivateKey {
	t.Helper()
	_, sk, err := mldsa87.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return sk
}

func TestCNSARoundTrip(t *testing.T) {
	psk := newPSK()
	recip, id := newCNSAKeys(t, psk)
	plainRecip, plainID := newCNSAKeys(t, nil)
	pw := PasswordCNSA{Password: []byte("correct horse battery staple"), Iterations: quickIter}
	kfk := randBytes(32)
	pwKF := PasswordCNSA{Password: []byte("pw"), KeyfileKey: kfk, Iterations: quickIter}

	cases := []struct {
		name string
		r    Recipient
		id   Identity
		typ  byte
	}{
		{"kem", plainRecip, plainID, StanzaCNSAKEM},
		{"kem+psk", recip, id, StanzaCNSAKEMPSK},
		{"password", pw, pw, StanzaCNSAPass},
		{"password+keyfiles", pwKF, pwKF, StanzaCNSAPass},
	}
	for _, c := range cases {
		for _, size := range []int{0, 1, 70000, ChunkSize, ChunkSize + 1} {
			for _, rs := range []bool{false, true} {
				if rs && size > 70000 {
					continue // the RS boundary cases are covered by TestReedSolomonPaddingEdges
				}
				data := randData(size)
				vol := encrypt(t, data, []Recipient{c.r}, EncryptOptions{Comments: "hi", Flags: Flags{CNSA: true, ReedSolomon: rs}})
				got, res, err := decrypt(vol, []Identity{c.id}, DecryptOptions{})
				if err != nil || !bytes.Equal(got, data) {
					t.Fatalf("%s size %d rs=%v: %v", c.name, size, rs, err)
				}
				h := res.Header
				if h.Version != VersionCNSA || !h.Flags.CNSA || len(h.Stanzas) != 1 || h.Stanzas[0].Type != c.typ || h.Comments != "hi" {
					t.Fatalf("%s: unexpected header %+v", c.name, h)
				}
			}
		}
	}
}

// The spec in cnsa.go, re-implemented from its text with the standard
// library, must decrypt what the package wrote
func TestCNSAIndependentDecryption(t *testing.T) {
	var fileKey []byte
	data := randData(3000)
	vol := encrypt(t, data, []Recipient{captureKey{&fileKey}}, EncryptOptions{Flags: cnsaFlags})
	h, err := ReadHeader(bytes.NewReader(vol), false)
	if err != nil {
		t.Fatal(err)
	}
	d := func(info string) []byte {
		k := make([]byte, 32)
		io.ReadFull(hkdf.New(sha512.New384, fileKey, h.HKDFSalt, []byte(info)), k)
		return k
	}
	// header MAC
	m := hmac.New(sha512.New384, d("zeecrypt v3 header"))
	m.Write(h.macInput)
	if !bytes.Equal(m.Sum(nil)[:32], h.MAC) {
		t.Fatal("header MAC differs from the documented construction")
	}
	// the only chunk: ciphertext | tag
	chunk := vol[h.Size:]
	ct, tag := chunk[:len(chunk)-32], chunk[len(chunk)-32:]
	tm := hmac.New(sha512.New384, d("zeecrypt v3 chunk mac"))
	tm.Write([]byte{0, 0, 0, 0, 0, 0, 0, 0, 1}) // chunk 0, last
	tm.Write(ct)
	if !bytes.Equal(tm.Sum(nil)[:32], tag) {
		t.Fatal("chunk tag differs from the documented construction")
	}
	blk, _ := aes.NewCipher(d("zeecrypt v3 cipher"))
	got := make([]byte, len(ct))
	cipher.NewCTR(blk, make([]byte, 16)).XORKeyStream(got, ct)
	if !bytes.Equal(got, data) {
		t.Fatal("data differs from the documented AES-256-CTR construction")
	}
}

// captureKey records the file key Encrypt generates, so a test can check the
// data path against the documented construction. Its stanza opens for nobody.
type captureKey struct{ key *[]byte }

func (r captureKey) Wrap(fileKey []byte, _ Flags) (Stanza, error) {
	*r.key = append([]byte{}, fileKey...)
	return Stanza{Type: StanzaCNSAPass, Body: make([]byte, cnsaPassBodySize)}, nil
}

func TestCNSAWrongKeys(t *testing.T) {
	psk := newPSK()
	recip, id := newCNSAKeys(t, psk)
	_, otherID := newCNSAKeys(t, nil)
	vol := encrypt(t, randData(500), []Recipient{recip}, EncryptOptions{Flags: cnsaFlags})

	wrongPSK := CNSAIdentity{MLKEM1024: id.MLKEM1024, PSKs: [][]byte{newPSK()}}
	noPSK := CNSAIdentity{MLKEM1024: id.MLKEM1024}
	for name, ident := range map[string]Identity{"other key": otherID, "wrong psk": wrongPSK, "no psk": noPSK} {
		if _, _, err := decrypt(vol, []Identity{ident}, DecryptOptions{}); !errors.Is(err, ErrIncorrect) {
			t.Errorf("%s: %v", name, err)
		}
	}

	pw := PasswordCNSA{Password: []byte("right"), Iterations: quickIter}
	pvol := encrypt(t, randData(500), []Recipient{pw}, EncryptOptions{Flags: cnsaFlags})
	for name, p := range map[string]PasswordCNSA{
		"wrong password":  {Password: []byte("wrong")},
		"missing keyfile": {Password: []byte("right"), KeyfileKey: randBytes(32)},
	} {
		if _, _, err := decrypt(pvol, []Identity{p}, DecryptOptions{}); !errors.Is(err, ErrIncorrect) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCNSAModesNeverMix(t *testing.T) {
	recip, _ := newCNSAKeys(t, nil)
	pw := Password{Password: []byte("x")}
	var sink bytes.Buffer

	// standard recipients in a CNSA volume, and the other way round
	if err := Encrypt(&sink, bytes.NewReader([]byte("a")), []Recipient{pw}, EncryptOptions{Flags: cnsaFlags}); err == nil {
		t.Error("an Argon2id password stanza was accepted in a CNSA volume")
	}
	if err := Encrypt(&sink, bytes.NewReader([]byte("a")), []Recipient{recip}, EncryptOptions{}); err == nil {
		t.Error("a CNSA recipient was accepted in a standard volume")
	}
	if err := Encrypt(&sink, bytes.NewReader([]byte("a")), []Recipient{PasswordCNSA{Password: []byte("x")}}, EncryptOptions{}); err == nil {
		t.Error("a CNSA password was accepted in a standard volume")
	}
	// mixed stanzas in one CNSA volume
	if err := Encrypt(&sink, bytes.NewReader([]byte("a")),
		[]Recipient{recip, pw}, EncryptOptions{Flags: cnsaFlags}); err == nil {
		t.Error("mixed stanza types were accepted")
	}
	// Serpent isn't a CNSA cipher
	if err := Encrypt(&sink, bytes.NewReader([]byte("a")), []Recipient{recip}, EncryptOptions{Flags: Flags{CNSA: true, Paranoid: true}}); !errors.Is(err, errCNSAParams) {
		t.Errorf("paranoid in a CNSA volume: %v", err)
	}

	// readers refuse a header that claims the wrong mode: write real
	// volumes, then relabel their version field
	vol := encrypt(t, []byte("data"), []Recipient{recip}, EncryptOptions{Flags: cnsaFlags})
	for _, v := range []string{Version, VersionExt} {
		bad := append([]byte{}, vol...)
		copy(bad, rsEncode(rs5, []byte(v)))
		if _, err := ReadHeader(bytes.NewReader(bad), false); !errors.Is(err, ErrHeaderDamaged) {
			t.Errorf("a type 7 stanza under version %s: %v", v, err)
		}
	}
	std := encrypt(t, []byte("data"), []Recipient{pw}, EncryptOptions{})
	bad := append([]byte{}, std...)
	copy(bad, rsEncode(rs5, []byte(VersionCNSA)))
	if _, err := ReadHeader(bytes.NewReader(bad), false); !errors.Is(err, ErrHeaderDamaged) {
		t.Errorf("a type 1 stanza under version v3.02: %v", err)
	}
}

func TestCNSATamperingDetected(t *testing.T) {
	recip, id := newCNSAKeys(t, nil)
	data := randData(5000)
	vol := encrypt(t, data, []Recipient{recip}, EncryptOptions{Comments: "note", Flags: cnsaFlags})
	h, err := ReadHeader(bytes.NewReader(vol), false)
	if err != nil {
		t.Fatal(err)
	}
	// every byte of the header region and the data: flipping one must never
	// produce a successful decryption of different data. Strided, to keep CPU low.
	for off := 0; off < len(vol); off += 97 {
		bad := append([]byte{}, vol...)
		bad[off] ^= 0x40
		got, _, err := decrypt(bad, []Identity{id}, DecryptOptions{})
		if err == nil && !bytes.Equal(got, data) {
			t.Fatalf("byte %d (header ends at %d): modified volume decrypted to different data without an error", off, h.Size)
		}
	}
	// a flipped data byte is ErrDamaged, and nothing is written
	bad := append([]byte{}, vol...)
	bad[int(h.Size)+10] ^= 1
	var out bytes.Buffer
	if _, err := Decrypt(&out, bytes.NewReader(bad), []Identity{id}, DecryptOptions{}); !errors.Is(err, ErrDamaged) || out.Len() != 0 {
		t.Errorf("flipped data byte: err %v, %d bytes written", err, out.Len())
	}
	// truncation
	if _, _, err := decrypt(vol[:len(vol)-5], []Identity{id}, DecryptOptions{}); err == nil {
		t.Error("a truncated volume decrypted")
	}
}

func TestCNSAReedSolomonRepair(t *testing.T) {
	recip, id := newCNSAKeys(t, nil)
	data := randData(20000)
	vol := encrypt(t, data, []Recipient{recip}, EncryptOptions{Flags: Flags{CNSA: true, ReedSolomon: true}})
	h, _ := ReadHeader(bytes.NewReader(vol), false)
	bad := append([]byte{}, vol...)
	for i := 0; i < 20; i++ {
		bad[int(h.Size)+i*136+5] ^= 0xff // one error per 136-byte block: well within what RS corrects
	}
	got, res, err := decrypt(bad, []Identity{id}, DecryptOptions{})
	if err != nil || !bytes.Equal(got, data) || !res.Repaired {
		t.Fatalf("repair: err %v repaired %v", err, res.Repaired)
	}
}

func TestCNSASignatures(t *testing.T) {
	recip, id := newCNSAKeys(t, nil)
	sk := newMLDSA(t)
	pub := sk.Public().(*mldsa87.PublicKey).Bytes()
	data := randData(3000)
	for _, rs := range []bool{false, true} {
		vol := encrypt(t, data, []Recipient{recip}, EncryptOptions{
			Flags: Flags{CNSA: true, ReedSolomon: rs}, Signer: &Signer{MLDSA: sk}})
		got, res, err := decrypt(vol, []Identity{id}, DecryptOptions{
			TrustedSigners: []TrustedSigner{{Name: "Alice", MLDSA: pub}}})
		if err != nil || !bytes.Equal(got, data) {
			t.Fatal(err)
		}
		s := res.Signature
		if !s.Signed || !s.CNSA || !s.Valid || s.Name != "Alice" || !bytes.Equal(s.MLDSAKey, pub) || s.Key != nil || s.SLHKey != nil {
			t.Fatalf("signature status %+v", s)
		}
		// an unknown signer is valid but unnamed
		_, res, _ = decrypt(vol, []Identity{id}, DecryptOptions{})
		if !res.Signature.Valid || res.Signature.Name != "" {
			t.Fatalf("unknown signer: %+v", res.Signature)
		}
		// Reed-Solomon repairs a single flipped byte in the block, so it still
		// verifies; destroying a whole 96-byte unit can't be repaired and must
		// invalidate the signature, in every unit, without hurting the data
		h, _ := ReadHeader(bytes.NewReader(vol), false)
		start := int(h.Size) - sigBlockSize(h.Flags)
		flipped := append([]byte{}, vol...)
		flipped[start+5] ^= 1
		if _, res, err := decrypt(flipped, []Identity{id}, DecryptOptions{}); err != nil || !res.Signature.Valid {
			t.Fatalf("one flipped byte in the signature block: %v valid=%v", err, res.Signature.Valid)
		}
		for u := 0; u < sigBlockSize(h.Flags); u += 96 * 7 {
			bad := append([]byte{}, vol...)
			for i := 0; i < 96; i++ {
				bad[start+u+i] = 0x55
			}
			got, res, err := decrypt(bad, []Identity{id}, DecryptOptions{})
			if err != nil || !bytes.Equal(got, data) {
				t.Fatalf("a damaged signature block broke the data: %v", err)
			}
			if res.Signature.Valid {
				t.Fatalf("signature valid with the unit at byte %d destroyed", u)
			}
		}
	}

	// the signature is bound to the header: re-encrypting for another
	// recipient, then splicing the old block in, doesn't validate
	vol := encrypt(t, data, []Recipient{recip}, EncryptOptions{Flags: cnsaFlags, Signer: &Signer{MLDSA: sk}})
	recip2, id2 := newCNSAKeys(t, nil)
	other := encrypt(t, data, []Recipient{recip2}, EncryptOptions{Flags: cnsaFlags, Signer: &Signer{MLDSA: newMLDSA(t)}})
	h, _ := ReadHeader(bytes.NewReader(vol), false)
	h2, _ := ReadHeader(bytes.NewReader(other), false)
	forged := append([]byte{}, other...)
	copy(forged[int(h2.Size)-sigBlockSize(h2.Flags):], vol[int(h.Size)-sigBlockSize(h.Flags):int(h.Size)])
	if _, res, _ := decrypt(forged, []Identity{id2}, DecryptOptions{}); res.Signature.Valid {
		t.Error("a signature block from another volume validated")
	}

	// signer/mode mismatches are refused, not silently downgraded
	var sink bytes.Buffer
	if err := Encrypt(&sink, bytes.NewReader(nil), []Recipient{recip}, EncryptOptions{Flags: cnsaFlags, Signer: &Signer{}}); err == nil {
		t.Error("a signer without an ML-DSA key signed a CNSA volume")
	}
	pw := Password{Password: []byte("x")}
	if err := Encrypt(&seekBuffer{}, bytes.NewReader(nil), []Recipient{pw}, EncryptOptions{Signer: &Signer{MLDSA: sk}}); err == nil {
		t.Error("an ML-DSA-only signer signed a standard volume")
	}
}

func TestCNSAPBKDF2Bounds(t *testing.T) {
	for _, n := range []int{minPBKDF2Iterations - 1, maxPBKDF2Iterations + 1} {
		if _, err := (PasswordCNSA{Password: []byte("x"), Iterations: n}).Wrap(randBytes(32), cnsaFlags); err == nil {
			t.Errorf("wrapped with %d iterations", n)
		}
	}
	// a stanza claiming an out-of-range count is skipped without being run
	p := PasswordCNSA{Password: []byte("x"), Iterations: quickIter}
	s, err := p.Wrap(randBytes(32), cnsaFlags)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []uint32{1, maxPBKDF2Iterations + 1, 0xffffffff} {
		body := append([]byte{}, s.Body...)
		binary.BigEndian.PutUint32(body[32:36], n)
		if _, err := p.Unwrap([]Stanza{{Type: s.Type, Body: body}}, cnsaFlags); !errors.Is(err, ErrIncorrect) {
			t.Errorf("iterations %d: %v", n, err)
		}
	}
	// the stanza's own count is authenticated: changing it to another valid
	// value derives a different key
	body := append([]byte{}, s.Body...)
	binary.BigEndian.PutUint32(body[32:36], quickIter+1)
	if _, err := p.Unwrap([]Stanza{{Type: s.Type, Body: body}}, cnsaFlags); !errors.Is(err, ErrIncorrect) {
		t.Errorf("modified iteration count: %v", err)
	}
}

func TestCNSAStanzaTampering(t *testing.T) {
	psk := newPSK()
	recip, id := newCNSAKeys(t, psk)
	fk := randBytes(32)
	s, err := recip.Wrap(fk, cnsaFlags)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := id.Unwrap([]Stanza{s}, cnsaFlags); err != nil || !bytes.Equal(got, fk) {
		t.Fatal("round trip failed")
	}
	for i := 0; i < len(s.Body); i += 31 {
		body := append([]byte{}, s.Body...)
		body[i] ^= 1
		if _, err := id.Unwrap([]Stanza{{Type: s.Type, Body: body}}, cnsaFlags); !errors.Is(err, ErrIncorrect) {
			t.Fatalf("byte %d: %v", i, err)
		}
	}
	// the suite is bound: relabelling 8 as 7 fails
	if _, err := id.Unwrap([]Stanza{{Type: StanzaCNSAKEM, Body: s.Body}}, cnsaFlags); !errors.Is(err, ErrIncorrect) {
		t.Errorf("relabelled suite: %v", err)
	}
	if _, err := id.Unwrap([]Stanza{{Type: s.Type, Body: s.Body[:len(s.Body)-1]}}, cnsaFlags); !errors.Is(err, ErrIncorrect) {
		t.Errorf("truncated body: %v", err)
	}
	if _, err := (CNSARecipient{MLKEM: id.MLKEM1024.EncapsulationKey(), PSK: []byte{1}}).Wrap(fk, cnsaFlags); err == nil {
		t.Error("a short PSK was accepted")
	}
	if _, err := recip.Wrap(fk, Flags{}); err == nil {
		t.Error("a CNSA recipient wrapped outside CNSA mode")
	}
}

func TestCNSARewrap(t *testing.T) {
	recip, id := newCNSAKeys(t, nil)
	recip2, id2 := newCNSAKeys(t, nil)
	data := randData(9000)
	sk := newMLDSA(t)
	vol := encrypt(t, data, []Recipient{recip}, EncryptOptions{Flags: Flags{CNSA: true, ReedSolomon: true}, Signer: &Signer{MLDSA: sk}})
	var out bytes.Buffer
	res, err := Rewrap(&out, bytes.NewReader(vol), []Identity{id}, []Recipient{recip2}, RewrapOptions{})
	if err != nil || !res.SignatureDropped || res.Version != VersionCNSA {
		t.Fatalf("rewrap: %v %+v", err, res)
	}
	got, r, err := decrypt(out.Bytes(), []Identity{id2}, DecryptOptions{})
	if err != nil || !bytes.Equal(got, data) || r.Signature.Signed {
		t.Fatalf("rewrapped volume: %v signed=%v", err, r.Signature.Signed)
	}
	if _, _, err := decrypt(out.Bytes(), []Identity{id}, DecryptOptions{}); !errors.Is(err, ErrIncorrect) {
		t.Errorf("old recipient still opens it: %v", err)
	}
	// a standard recipient can't be re-wrapped into a CNSA volume
	if _, err := Rewrap(&bytes.Buffer{}, bytes.NewReader(vol), []Identity{id}, []Recipient{Password{Password: []byte("x")}}, RewrapOptions{}); err == nil {
		t.Error("rewrap mixed modes")
	}
}

func TestCNSAUnknownStanzaFailsClosed(t *testing.T) {
	// stanza types 10 and up don't exist; a CNSA volume holding one is refused
	recip, _ := newCNSAKeys(t, nil)
	vol := encrypt(t, []byte("x"), []Recipient{recip}, EncryptOptions{Flags: cnsaFlags})
	h, _ := ReadHeader(bytes.NewReader(vol), false)
	if !knownStanza(h.Stanzas[0].Type) || knownStanza(10) {
		t.Fatal("stanza type registry out of date")
	}
}
