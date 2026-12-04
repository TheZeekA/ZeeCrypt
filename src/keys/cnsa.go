package keys

// CNSA 2.0 keys (identity file format 3).
//
// A separate key set for CNSA 2.0 mode volumes (see volume/cnsa.go): an
// ML-KEM-1024 key to encrypt to you and an ML-DSA-87 key to check your
// signatures. Nothing else goes in it: no X25519, Ed25519, FrodoKEM or SLH-DSA.
// It is independent of the rest of the identity, so adding it changes no
// existing key, fingerprint or contact.
//
// Public key ("zeecryptcnsa1…", about 7 KB of text, shared as a file):
//
//	version (1) | ML-KEM-1024 encapsulation key (1568) | ML-DSA-87 public key (2592)
//
// Identity file lines (format 3; older versions refuse the file):
//
//	ZEECRYPT-SECRET-KEY-CNSA-1…      ML-KEM-1024 seed (64) | ML-DSA-87 seed (32)
//	contactcnsa: <public key> <shared secret or -> <name>
//
// CNSA contacts are a separate list from Contacts, since a CNSA public key has
// no X25519/Ed25519 parts to sit in a PublicKey.

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"strings"

	"ZeeCrypt/volume"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

const (
	publicCNSAHRP = "zeecryptcnsa"
	secretCNSAHRP = "ZEECRYPT-SECRET-KEY-CNSA-"

	cnsaKeyVersion = 1
	cnsaPublicSize = 1 + mlkem.EncapsulationKeySize1024 + mldsa87.PublicKeySize
	cnsaSecretSize = mlkem.SeedSize + mldsa87.SeedSize
)

var errBadCNSAKey = errors.New("not a ZeeCrypt CNSA 2.0 public key")

// CNSAPublicKey is someone's CNSA 2.0 public key
type CNSAPublicKey struct {
	MLKEM *mlkem.EncapsulationKey1024
	MLDSA []byte // ML-DSA-87 public key
}

// String is the text form to share (as a file)
func (p CNSAPublicKey) String() string {
	b := append([]byte{cnsaKeyVersion}, p.MLKEM.Bytes()...)
	return encode(publicCNSAHRP, append(b, p.MLDSA...))
}

// Fingerprint covers both component keys
func (p CNSAPublicKey) Fingerprint() string {
	return volume.FingerprintV2("cnsa key", p.MLKEM.Bytes(), p.MLDSA)
}

// SigningFingerprint is what a volume's signature shows for this signer
func (p CNSAPublicKey) SigningFingerprint() string { return volume.SigningFingerprintCNSA(p.MLDSA) }

// Equal compares two CNSA public keys
func (p CNSAPublicKey) Equal(o CNSAPublicKey) bool {
	return bytes.Equal(p.MLKEM.Bytes(), o.MLKEM.Bytes()) && bytes.Equal(p.MLDSA, o.MLDSA)
}

// Recipient encrypts to this key in CNSA 2.0 mode, with a shared secret if given
func (p CNSAPublicKey) Recipient(psk []byte) volume.Recipient {
	return volume.CNSARecipient{MLKEM: p.MLKEM, PSK: psk}
}

// ParseCNSAPublicKey reads a "zeecryptcnsa1…" key. Surrounding spaces and line
// breaks are ignored.
func ParseCNSAPublicKey(s string) (CNSAPublicKey, error) {
	if len(s) > maxPublicKeyText {
		return CNSAPublicKey{}, errBadCNSAKey
	}
	hrp, b, err := decode(strings.Join(strings.Fields(s), ""))
	if err != nil || hrp != publicCNSAHRP || len(b) < 1 {
		return CNSAPublicKey{}, errBadCNSAKey
	}
	if b[0] != cnsaKeyVersion {
		if b[0] > cnsaKeyVersion {
			return CNSAPublicKey{}, ErrNewerFormat
		}
		return CNSAPublicKey{}, errBadCNSAKey
	}
	if len(b) != cnsaPublicSize {
		return CNSAPublicKey{}, errBadCNSAKey
	}
	k, err := mlkem.NewEncapsulationKey1024(b[1 : 1+mlkem.EncapsulationKeySize1024])
	if err != nil {
		return CNSAPublicKey{}, errBadCNSAKey
	}
	dsa := append([]byte{}, b[1+mlkem.EncapsulationKeySize1024:]...)
	var pk mldsa87.PublicKey
	if pk.UnmarshalBinary(dsa) != nil {
		return CNSAPublicKey{}, errBadCNSAKey
	}
	return CNSAPublicKey{MLKEM: k, MLDSA: dsa}, nil
}

// CNSAContact is a trusted person's CNSA 2.0 key, with an optional shared secret
type CNSAContact struct {
	Name string
	Key  CNSAPublicKey
	PSK  []byte
}

// Recipient encrypts to this contact in CNSA 2.0 mode
func (c CNSAContact) Recipient() volume.Recipient { return c.Key.Recipient(c.PSK) }

type cnsaKeys struct {
	kem     *mlkem.DecapsulationKey1024
	dsaSeed [mldsa87.SeedSize]byte
	dsa     *mldsa87.PrivateKey
}

func newCNSAKeys(kemSeed []byte, dsaSeed [mldsa87.SeedSize]byte) (*cnsaKeys, error) {
	k, err := mlkem.NewDecapsulationKey1024(kemSeed)
	if err != nil {
		return nil, err
	}
	_, sk := mldsa87.NewKeyFromSeed(&dsaSeed)
	return &cnsaKeys{kem: k, dsaSeed: dsaSeed, dsa: sk}, nil
}

// HasCNSA reports whether the identity has CNSA 2.0 keys
func (id *Identity) HasCNSA() bool { return id.cnsa != nil }

// AddCNSA creates the identity's CNSA 2.0 keys. It does nothing if it has them.
func (id *Identity) AddCNSA() error {
	if id.cnsa != nil {
		return nil
	}
	seed := make([]byte, mlkem.SeedSize)
	var dsa [mldsa87.SeedSize]byte
	if _, err := rand.Read(seed); err != nil {
		return err
	}
	if _, err := rand.Read(dsa[:]); err != nil {
		return err
	}
	k, err := newCNSAKeys(seed, dsa)
	if err != nil {
		return err
	}
	id.cnsa = k
	return nil
}

// CNSAPublic is the public key to give people who lock files for you in CNSA
// 2.0 mode. It panics without CNSA keys (check HasCNSA).
func (id *Identity) CNSAPublic() CNSAPublicKey {
	return CNSAPublicKey{MLKEM: id.cnsa.kem.EncapsulationKey(), MLDSA: id.cnsa.dsa.Public().(*mldsa87.PublicKey).Bytes()}
}

// CNSAOpener opens CNSA 2.0 mode volumes encrypted to this identity, with every
// CNSA contact's shared secret
func (id *Identity) CNSAOpener() volume.Identity {
	if id.cnsa == nil {
		return volume.CNSAIdentity{}
	}
	o := volume.CNSAIdentity{MLKEM1024: id.cnsa.kem}
	for _, c := range id.CNSAContacts {
		if c.PSK != nil {
			o.PSKs = append(o.PSKs, c.PSK)
		}
	}
	return o
}

// CNSASigner signs CNSA 2.0 mode volumes (ML-DSA-87), or is nil without CNSA keys
func (id *Identity) CNSASigner() *volume.Signer {
	if id.cnsa == nil {
		return nil
	}
	return &volume.Signer{MLDSA: id.cnsa.dsa}
}

// AddCNSAContact adds or renames a CNSA contact
func (id *Identity) AddCNSAContact(name string, key CNSAPublicKey) error {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 || strings.ContainsAny(name, "\r\n") {
		return errors.New("enter a name of up to 64 characters")
	}
	if id.cnsa != nil && key.Equal(id.CNSAPublic()) {
		return errors.New("that's your own key")
	}
	for i, c := range id.CNSAContacts {
		if c.Key.Equal(key) {
			id.CNSAContacts[i].Name = name
			return nil
		}
	}
	id.CNSAContacts = append(id.CNSAContacts, CNSAContact{Name: name, Key: key})
	return nil
}

// RemoveCNSAContact removes the CNSA contact at index i
func (id *Identity) RemoveCNSAContact(i int) {
	if i >= 0 && i < len(id.CNSAContacts) {
		id.CNSAContacts = append(id.CNSAContacts[:i], id.CNSAContacts[i+1:]...)
	}
}

// SetCNSAPSK attaches a shared secret to CNSA contact i (nil removes it)
func (id *Identity) SetCNSAPSK(i int, psk []byte) error {
	if i < 0 || i >= len(id.CNSAContacts) {
		return errors.New("no such contact")
	}
	if psk != nil && len(psk) != volume.PSKSize {
		return errors.New("a shared secret is 32 bytes")
	}
	if psk == nil {
		id.CNSAContacts[i].PSK = nil
		return nil
	}
	id.CNSAContacts[i].PSK = append([]byte{}, psk...)
	return nil
}

func (id *Identity) parseCNSASecret(b []byte) error {
	if len(b) != cnsaSecretSize {
		return errDamaged
	}
	var dsa [mldsa87.SeedSize]byte
	copy(dsa[:], b[mlkem.SeedSize:])
	k, err := newCNSAKeys(b[:mlkem.SeedSize], dsa)
	if err != nil {
		return errDamaged
	}
	id.cnsa = k
	return nil
}
