package volume

// Public-key recipient stanzas. Four suites, each a stanza type:
//
//	2  X25519 + ML-KEM-768                         (v3.0.0)
//	4  X25519 + ML-KEM-768 + pre-shared secret     (v3.01)
//	5  X25519 + ML-KEM-1024 + FrodoKEM-640-SHAKE   (v3.01)
//	6  suite 5 + pre-shared secret                 (v3.01)
//
// X25519 alone would fall to a large quantum computer; ML-KEM (FIPS 203)
// is designed to resist one, and X25519 keeps the stanza secure even if
// ML-KEM turns out to be weak. Suites 5 and 6 add FrodoKEM, whose security
// rests on unstructured lattices rather than the module lattices behind
// ML-KEM, and a pre-shared secret keeps a volume secret even if every
// public-key algorithm fails. Each wrap key needs ALL the shared secrets.
//
// Suite 2 body (1168 bytes):
//
//	ephemeral X25519 public key (32) | ML-KEM-768 ciphertext (1088) | wrapped file key (32 + 16)
//
// wrap key = HKDF-SHA3-256(x25519 secret | ML-KEM secret,
//                          salt = SHA3-256(ephemeral key | ciphertext | recipient X25519 key | recipient ML-KEM key),
//                          info = "zeecrypt v3 recipient stanza")
//
// Suites 4 to 6 use suiteWrapKey (suites.go) instead, which hashes the suite
// ID, every ciphertext and every public key into the salt and length-prefixes
// every input. Suite 2 stays exactly as v3.0.0 wrote it.
//
// Stanzas carry no key ID: a recipient finds theirs by trying to open each
// one, so the header doesn't say who the recipients are.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"io"

	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/sha3"
)

const recipientBodySize = 32 + mlkem.CiphertextSize768 + 32 + 16

// PSKSize is the size of a pre-shared secret
const PSKSize = 32

// HybridRecipient encrypts to someone's public key. With a PSK it makes a
// suite 4 stanza, which only someone holding the same secret can open.
type HybridRecipient struct {
	X25519 *ecdh.PublicKey
	MLKEM  *mlkem.EncapsulationKey768
	PSK    []byte // PSKSize bytes, or nil
}

// HybridIdentity is the matching private key. The optional fields enable the
// newer suites: MLKEM1024 and Frodo for suites 5 and 6, PSKs (every shared
// secret you hold, one per contact) for suites 4 and 6.
type HybridIdentity struct {
	X25519 *ecdh.PrivateKey
	MLKEM  *mlkem.DecapsulationKey768

	MLKEM1024 *mlkem.DecapsulationKey1024
	Frodo     *FrodoPrivateKey
	PSKs      [][]byte
}

func recipientWrapKey(xShared, kShared, ephemeral, ct []byte, x *ecdh.PublicKey, k *mlkem.EncapsulationKey768) []byte {
	t := sha3.New256()
	t.Write(ephemeral)
	t.Write(ct)
	t.Write(x.Bytes())
	t.Write(k.Bytes())
	ikm := append(append([]byte{}, xShared...), kShared...)
	key := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha3.New256, ikm, t.Sum(nil), []byte("zeecrypt v3 recipient stanza")), key); err != nil {
		panic(err)
	}
	return key
}

func (r HybridRecipient) Wrap(fileKey []byte, _ Flags) (Stanza, error) {
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Stanza{}, err
	}
	xShared, err := eph.ECDH(r.X25519)
	if err != nil {
		return Stanza{}, err // a low-order public key
	}
	kShared, ct := r.MLKEM.Encapsulate()
	ephPub := eph.PublicKey().Bytes()
	typ := StanzaRecipient
	var k []byte
	if r.PSK != nil {
		if len(r.PSK) != PSKSize {
			return Stanza{}, errBadPSK
		}
		typ = StanzaRecipientPSK
		k = suiteWrapKey(typ, labelSuite4,
			[][]byte{xShared, kShared, r.PSK},
			[][]byte{ephPub, ct, r.X25519.Bytes(), r.MLKEM.Bytes()})
	} else {
		k = recipientWrapKey(xShared, kShared, ephPub, ct, r.X25519, r.MLKEM)
	}
	body := append(append(append([]byte{}, ephPub...), ct...), seal(k, fileKey, typ)...)
	return Stanza{Type: typ, Body: body}, nil
}

func (id HybridIdentity) Unwrap(stanzas []Stanza, _ Flags) ([]byte, error) {
	for _, s := range stanzas {
		var fk []byte
		var ok bool
		switch s.Type {
		case StanzaRecipient, StanzaRecipientPSK:
			fk, ok = id.unwrap768(s)
		case StanzaPQ, StanzaPQPSK:
			fk, ok = id.unwrapPQ(s)
		}
		if ok {
			return fk, nil
		}
	}
	return nil, ErrIncorrect
}

// unwrap768 opens a suite 2 or suite 4 stanza
func (id HybridIdentity) unwrap768(s Stanza) ([]byte, bool) {
	if len(s.Body) != recipientBodySize || id.X25519 == nil || id.MLKEM == nil {
		return nil, false
	}
	if s.Type == StanzaRecipientPSK && len(id.PSKs) == 0 {
		return nil, false
	}
	xPub := id.X25519.PublicKey()
	kPub := id.MLKEM.EncapsulationKey()
	ephPub := s.Body[:32]
	ct := s.Body[32 : 32+mlkem.CiphertextSize768]
	wrapped := s.Body[32+mlkem.CiphertextSize768:]
	eph, err := ecdh.X25519().NewPublicKey(ephPub)
	if err != nil {
		return nil, false
	}
	xShared, err := id.X25519.ECDH(eph)
	if err != nil || bytes.Equal(xShared, make([]byte, 32)) {
		return nil, false
	}
	// ML-KEM decapsulation never fails on a well-formed ciphertext; a
	// stanza for someone else just gives a different secret, and the
	// wrapped key then doesn't open
	kShared, err := id.MLKEM.Decapsulate(ct)
	if err != nil {
		return nil, false
	}
	if s.Type == StanzaRecipient {
		k := recipientWrapKey(xShared, kShared, ephPub, ct, xPub, kPub)
		return open(k, wrapped, StanzaRecipient)
	}
	for _, psk := range id.PSKs {
		if len(psk) != PSKSize {
			continue
		}
		k := suiteWrapKey(StanzaRecipientPSK, labelSuite4,
			[][]byte{xShared, kShared, psk},
			[][]byte{ephPub, ct, xPub.Bytes(), kPub.Bytes()})
		if fk, ok := open(k, wrapped, StanzaRecipientPSK); ok {
			return fk, true
		}
	}
	return nil, false
}
