package volume

// Recipient suites added in format v3.01 (stanza types 4 to 6), and the
// combiner they share.
//
// Combiner. One HKDF-SHA3-256 call takes, in this order:
//
//	ikm  = lp(every shared secret)
//	salt = SHA3-256("zeecrypt v3 combiner" | stanza type | lp(every public input))
//	info = a label naming the suite and its components
//
// where lp prefixes each item with its 4-byte big-endian length, and the
// public inputs are the ephemeral key, every KEM ciphertext, and every one of
// the recipient's public keys. The stanza type (suite ID) is bound twice more:
// in the label, and as associated data of the wrapped file key. Nothing is
// XORed, and no secret reaches the KDF without the ciphertexts and public keys
// it came from. This follows the generic "hash everything" KEM combiner
// (see the combiner analyses cited in NIST SP 800-227) rather than a new design.
//
// Suite 5 body:
//
//	ephemeral X25519 key (32) | ML-KEM-1024 ciphertext (1568) | FrodoKEM-640 ciphertext (9720) | wrapped file key (48)

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"

	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/frodo/frodo640shake"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/sha3"
)

const (
	labelSuite4 = "zeecrypt v3 suite 4: x25519+mlkem768+psk"
	labelSuite5 = "zeecrypt v3 suite 5: x25519+mlkem1024+frodokem640shake"
	labelSuite6 = "zeecrypt v3 suite 6: x25519+mlkem1024+frodokem640shake+psk"
)

var errBadPSK = errors.New("a pre-shared secret must be 32 bytes")

// lp is the length-prefixed encoding of parts
func lp(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(p)))
		out = append(out, p...)
	}
	return out
}

// suiteWrapKey is the combiner above
func suiteWrapKey(stanzaType byte, label string, secrets, public [][]byte) []byte {
	t := sha3.New256()
	t.Write([]byte("zeecrypt v3 combiner"))
	t.Write([]byte{stanzaType})
	t.Write(lp(public...))
	key := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha3.New256, lp(secrets...), t.Sum(nil), []byte(label)), key); err != nil {
		panic(err) // can't happen: well under HKDF's output limit
	}
	return key
}

// ---------- FrodoKEM-640-SHAKE ----------

var frodoScheme = frodo640shake.Scheme()

// FrodoSeedSize is the size of the seed a FrodoKEM key pair derives from
func FrodoSeedSize() int { return frodoScheme.SeedSize() }

// FrodoPublicKey is a FrodoKEM-640-SHAKE public key (9,616 bytes)
type FrodoPublicKey struct{ k kem.PublicKey }

// FrodoPrivateKey is the matching private key
type FrodoPrivateKey struct{ k kem.PrivateKey }

// FrodoFromSeed derives a key pair; the seed is all that needs to be stored
func FrodoFromSeed(seed []byte) (*FrodoPublicKey, *FrodoPrivateKey, error) {
	if len(seed) != frodoScheme.SeedSize() {
		return nil, nil, errors.New("bad FrodoKEM seed")
	}
	pub, priv := frodoScheme.DeriveKeyPair(seed)
	return &FrodoPublicKey{pub}, &FrodoPrivateKey{priv}, nil
}

// ParseFrodoPublic reads a public key, checking its length
func ParseFrodoPublic(b []byte) (*FrodoPublicKey, error) {
	if len(b) != frodoScheme.PublicKeySize() {
		return nil, errors.New("bad FrodoKEM public key")
	}
	k, err := frodoScheme.UnmarshalBinaryPublicKey(b)
	if err != nil {
		return nil, err
	}
	return &FrodoPublicKey{k}, nil
}

// FrodoPublicKeySize is a public key's size in bytes
func FrodoPublicKeySize() int { return frodoScheme.PublicKeySize() }

// Bytes is the public key's encoding
func (p *FrodoPublicKey) Bytes() []byte {
	b, err := p.k.MarshalBinary()
	if err != nil {
		panic(err) // can't happen for a valid key
	}
	return b
}

// Public returns the matching public key
func (s *FrodoPrivateKey) Public() *FrodoPublicKey {
	return &FrodoPublicKey{s.k.Public().(kem.PublicKey)}
}

// ---------- Suites 5 and 6 ----------

// PQRecipient encrypts to a key holding all three KEMs. With a PSK it makes a
// suite 6 stanza.
type PQRecipient struct {
	X25519 *ecdh.PublicKey
	MLKEM  *mlkem.EncapsulationKey1024
	Frodo  *FrodoPublicKey
	PSK    []byte // PSKSize bytes, or nil
}

func (r PQRecipient) Wrap(fileKey []byte, _ Flags) (Stanza, error) {
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Stanza{}, err
	}
	xShared, err := eph.ECDH(r.X25519)
	if err != nil {
		return Stanza{}, err // a low-order public key
	}
	kShared, kCT := r.MLKEM.Encapsulate()
	fCT, fShared, err := frodoScheme.Encapsulate(r.Frodo.k)
	if err != nil {
		return Stanza{}, err
	}
	ephPub := eph.PublicKey().Bytes()
	typ, label := StanzaPQ, labelSuite5
	secrets := [][]byte{xShared, kShared, fShared}
	if r.PSK != nil {
		if len(r.PSK) != PSKSize {
			return Stanza{}, errBadPSK
		}
		typ, label = StanzaPQPSK, labelSuite6
		secrets = append(secrets, r.PSK)
	}
	k := suiteWrapKey(typ, label, secrets,
		[][]byte{ephPub, kCT, fCT, r.X25519.Bytes(), r.MLKEM.Bytes(), r.Frodo.Bytes()})
	body := append(append(append(append([]byte{}, ephPub...), kCT...), fCT...), seal(k, fileKey, typ)...)
	return Stanza{Type: typ, Body: body}, nil
}

func pqBodySize() int {
	return 32 + mlkem.CiphertextSize1024 + frodoScheme.CiphertextSize() + 32 + 16
}

// unwrapPQ opens a suite 5 or 6 stanza
func (id HybridIdentity) unwrapPQ(s Stanza) ([]byte, bool) {
	if id.X25519 == nil || id.MLKEM1024 == nil || id.Frodo == nil || len(s.Body) != pqBodySize() {
		return nil, false
	}
	if s.Type == StanzaPQPSK && len(id.PSKs) == 0 {
		return nil, false
	}
	ephPub := s.Body[:32]
	kCT := s.Body[32 : 32+mlkem.CiphertextSize1024]
	fCT := s.Body[32+mlkem.CiphertextSize1024 : len(s.Body)-48]
	wrapped := s.Body[len(s.Body)-48:]
	eph, err := ecdh.X25519().NewPublicKey(ephPub)
	if err != nil {
		return nil, false
	}
	xShared, err := id.X25519.ECDH(eph)
	if err != nil {
		return nil, false
	}
	kShared, err := id.MLKEM1024.Decapsulate(kCT)
	if err != nil {
		return nil, false
	}
	fShared, err := frodoScheme.Decapsulate(id.Frodo.k, fCT)
	if err != nil {
		return nil, false
	}
	public := [][]byte{ephPub, kCT, fCT, id.X25519.PublicKey().Bytes(), id.MLKEM1024.EncapsulationKey().Bytes(), id.Frodo.Public().Bytes()}
	if s.Type == StanzaPQ {
		k := suiteWrapKey(StanzaPQ, labelSuite5, [][]byte{xShared, kShared, fShared}, public)
		return open(k, wrapped, StanzaPQ)
	}
	for _, psk := range id.PSKs {
		if len(psk) != PSKSize {
			continue
		}
		k := suiteWrapKey(StanzaPQPSK, labelSuite6, [][]byte{xShared, kShared, fShared, psk}, public)
		if fk, ok := open(k, wrapped, StanzaPQPSK); ok {
			return fk, true
		}
	}
	return nil, false
}
