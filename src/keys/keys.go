// Package keys manages ZeeCrypt identities: key pairs for public-key
// recipients and sender signatures, and the list of trusted contacts.
//
// A legacy public key ("zeecrypt1…", v3.0.0) bundles an X25519 and an
// ML-KEM-768 key to encrypt to you, and an Ed25519 key to check your
// signatures. An upgraded identity adds ML-KEM-1024, FrodoKEM-640 and
// SLH-DSA keys; its public key ("zeecryptpq1…", about 20 KB, shared as a
// file) holds all of them, so senders use the strongest suite it supports.
// The identity file holds the matching private keys and your contacts,
// encrypted with a password as a v3 volume, the way age protects
// passphrase-encrypted identities.
package keys

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"ZeeCrypt/volume"

	"github.com/cloudflare/circl/sign/slhdsa"
)

const (
	publicHRP   = "zeecrypt"
	publicPQHRP = "zeecryptpq"
	secretHRP   = "ZEECRYPT-SECRET-KEY-"
	secretPQHRP = "ZEECRYPT-SECRET-KEY-PQ-"
	pskHRP      = "zeecryptpsk"

	publicKeySize = 32 + ed25519.PublicKeySize + mlkem.EncapsulationKeySize768
	secretKeySize = 32 + ed25519.SeedSize + mlkem.SeedSize

	pqKeyVersion = 1

	// Limits on what a file or string may claim to be
	maxPublicKeyText = 128 << 10
	maxIdentityFile  = 32 << 20

	// currentFormat is the identity file format an upgraded identity is
	// written in; an identity that hasn't been upgraded is still written as
	// format 1, which v3.0.0 reads
	currentFormat = 2

	// cnsaFormat is the identity file format with CNSA 2.0 keys or contacts
	// (see cnsa.go); it is the newest format this version reads
	cnsaFormat = 3
)

// ErrNewerFormat means a key or identity file was made by a newer ZeeCrypt
var ErrNewerFormat = errors.New("made by a newer version of ZeeCrypt: update to use it")

var errBadKey = errors.New("not a ZeeCrypt public key")

// PublicKey is someone's ZeeCrypt public key. The first three fields are the
// legacy key; MLKEM1024, Frodo and SLH are set only in an upgraded key.
type PublicKey struct {
	X25519  *ecdh.PublicKey
	Ed25519 ed25519.PublicKey
	MLKEM   *mlkem.EncapsulationKey768

	MLKEM1024 *mlkem.EncapsulationKey1024
	Frodo     *volume.FrodoPublicKey
	SLH       []byte // SLH-DSA public key
}

// Upgraded reports whether the key holds the post-quantum extension keys
func (p PublicKey) Upgraded() bool { return p.MLKEM1024 != nil }

// String is the text form to share: "zeecrypt1…" for a legacy key (short
// enough to paste), "zeecryptpq1…" for an upgraded one (share it as a file)
func (p PublicKey) String() string {
	b := append(append(append([]byte{}, p.X25519.Bytes()...), p.Ed25519...), p.MLKEM.Bytes()...)
	if !p.Upgraded() {
		return encode(publicHRP, b)
	}
	b = append([]byte{pqKeyVersion}, b...)
	b = append(append(append(b, p.MLKEM1024.Bytes()...), p.Frodo.Bytes()...), p.SLH...)
	return encode(publicPQHRP, b)
}

func (p PublicKey) legacyParts() [][]byte {
	return [][]byte{p.X25519.Bytes(), p.Ed25519, p.MLKEM.Bytes()}
}

// Fingerprint is a short form to compare over another channel. It covers
// EVERY component key, so a key with any part swapped has a different one.
// (v3.0.0 hashed only the Ed25519 key.)
func (p PublicKey) Fingerprint() string {
	if !p.Upgraded() {
		return volume.FingerprintV2("legacy key", p.legacyParts()...)
	}
	return volume.FingerprintV2("upgraded key", append(p.legacyParts(), p.MLKEM1024.Bytes(), p.Frodo.Bytes(), p.SLH)...)
}

// SigningFingerprint is the fingerprint shown for a volume's signer, who is
// identified by the signing keys alone: the Ed25519 key (legacy signature)
// or Ed25519 + SLH-DSA (hybrid)
func (p PublicKey) SigningFingerprint() string {
	return volume.SigningFingerprint(p.Ed25519, p.SLH)
}

// Kind names the key's generation, for the UI
func (p PublicKey) Kind() string {
	if p.Upgraded() {
		return "upgraded"
	}
	return "legacy"
}

// Recipient encrypts to this key with the strongest suite it supports
func (p PublicKey) Recipient() volume.Recipient { return p.RecipientWithPSK(nil) }

// RecipientWithPSK is Recipient with a pre-shared secret mixed in
func (p PublicKey) RecipientWithPSK(psk []byte) volume.Recipient {
	if p.Upgraded() {
		return volume.PQRecipient{X25519: p.X25519, MLKEM: p.MLKEM1024, Frodo: p.Frodo, PSK: psk}
	}
	return volume.HybridRecipient{X25519: p.X25519, MLKEM: p.MLKEM, PSK: psk}
}

// Equal compares two public keys
func (p PublicKey) Equal(o PublicKey) bool {
	if !(p.Ed25519.Equal(o.Ed25519) && p.X25519.Equal(o.X25519) && bytes.Equal(p.MLKEM.Bytes(), o.MLKEM.Bytes())) {
		return false
	}
	if p.Upgraded() != o.Upgraded() {
		return false
	}
	if !p.Upgraded() {
		return true
	}
	return bytes.Equal(p.MLKEM1024.Bytes(), o.MLKEM1024.Bytes()) &&
		bytes.Equal(p.Frodo.Bytes(), o.Frodo.Bytes()) && bytes.Equal(p.SLH, o.SLH)
}

// sameLegacyKey: the legacy components match, so o is the same person's key
// (an upgrade of p, or p itself)
func (p PublicKey) sameLegacyKey(o PublicKey) bool {
	return p.Ed25519.Equal(o.Ed25519) && p.X25519.Equal(o.X25519) && bytes.Equal(p.MLKEM.Bytes(), o.MLKEM.Bytes())
}

// ParsePublicKey reads a "zeecrypt1…" or "zeecryptpq1…" key. Surrounding
// spaces and line breaks (e.g. from wrapping in an email) are ignored.
func ParsePublicKey(s string) (PublicKey, error) {
	if len(s) > maxPublicKeyText {
		return PublicKey{}, errBadKey
	}
	s = strings.Join(strings.Fields(s), "")
	hrp, b, err := decode(s)
	if err != nil {
		return PublicKey{}, err
	}
	switch hrp {
	case publicHRP:
		return parseLegacy(b)
	case publicPQHRP:
		return parsePQ(b)
	}
	return PublicKey{}, errBadKey
}

func parseLegacy(b []byte) (PublicKey, error) {
	if len(b) != publicKeySize {
		return PublicKey{}, errBadKey
	}
	x, err := ecdh.X25519().NewPublicKey(b[:32])
	if err != nil {
		return PublicKey{}, err
	}
	k, err := mlkem.NewEncapsulationKey768(b[64:])
	if err != nil {
		return PublicKey{}, errBadKey
	}
	return PublicKey{X25519: x, Ed25519: ed25519.PublicKey(append([]byte{}, b[32:64]...)), MLKEM: k}, nil
}

func parsePQ(b []byte) (PublicKey, error) {
	slhSize := volume.SLHPublicKeySize()
	want := 1 + publicKeySize + mlkem.EncapsulationKeySize1024 + volume.FrodoPublicKeySize() + slhSize
	if len(b) < 1 {
		return PublicKey{}, errBadKey
	}
	if b[0] != pqKeyVersion {
		if b[0] > pqKeyVersion {
			return PublicKey{}, ErrNewerFormat
		}
		return PublicKey{}, errBadKey
	}
	if len(b) != want {
		return PublicKey{}, errBadKey
	}
	p, err := parseLegacy(b[1 : 1+publicKeySize])
	if err != nil {
		return PublicKey{}, err
	}
	rest := b[1+publicKeySize:]
	if p.MLKEM1024, err = mlkem.NewEncapsulationKey1024(rest[:mlkem.EncapsulationKeySize1024]); err != nil {
		return PublicKey{}, errBadKey
	}
	rest = rest[mlkem.EncapsulationKeySize1024:]
	if p.Frodo, err = volume.ParseFrodoPublic(rest[:volume.FrodoPublicKeySize()]); err != nil {
		return PublicKey{}, errBadKey
	}
	p.SLH = append([]byte{}, rest[volume.FrodoPublicKeySize():]...)
	if _, err := volume.ParseSLHPublic(p.SLH); err != nil {
		return PublicKey{}, errBadKey
	}
	return p, nil
}

// Contact is a trusted person: their volumes' signatures show their name.
// PSK, if set, is a secret you share with them alone and is mixed into every
// volume you encrypt to them (and tried on every volume you open).
type Contact struct {
	Name string
	Key  PublicKey
	PSK  []byte
}

// Recipient encrypts to this contact with the strongest suite their key
// supports, with their shared secret if you have one
func (c Contact) Recipient() volume.Recipient { return c.Key.RecipientWithPSK(c.PSK) }

// Identity is your private keys and contacts
type Identity struct {
	x25519   *ecdh.PrivateKey
	ed25519  ed25519.PrivateKey
	mlkem    *mlkem.DecapsulationKey768
	Contacts []Contact
	Created  time.Time

	// Present once upgraded
	mlkem1024 *mlkem.DecapsulationKey1024
	frodoSeed []byte
	frodo     *volume.FrodoPrivateKey
	frodoPub  *volume.FrodoPublicKey
	slh       *slhdsa.PrivateKey

	// CNSA 2.0 keys and contacts (cnsa.go), independent of the keys above
	cnsa         *cnsaKeys
	CNSAContacts []CNSAContact
}

// Generate creates a new identity (legacy keys; see Upgrade)
func Generate() (*Identity, error) {
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	k, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return &Identity{x25519: x, ed25519: ed, mlkem: k, Created: time.Now().UTC().Truncate(time.Second)}, nil
}

// Upgraded reports whether the identity has the post-quantum extension keys
func (id *Identity) Upgraded() bool { return id.mlkem1024 != nil }

// Upgrade adds ML-KEM-1024, FrodoKEM-640 and SLH-DSA key pairs and keeps the
// existing keys, so old volumes still open and your old public key still
// works for the old suite. It does nothing if already upgraded. Contacts
// then need your new public key to use the new suites.
func (id *Identity) Upgrade() error {
	if id.Upgraded() {
		return nil
	}
	k, err := mlkem.GenerateKey1024()
	if err != nil {
		return err
	}
	seed := make([]byte, volume.FrodoSeedSize())
	if _, err := rand.Read(seed); err != nil {
		return err
	}
	_, slhPriv, err := slhdsa.GenerateKey(rand.Reader, volume.SLHParams)
	if err != nil {
		return err
	}
	return id.setExtension(k, seed, &slhPriv)
}

func (id *Identity) setExtension(k *mlkem.DecapsulationKey1024, frodoSeed []byte, slh *slhdsa.PrivateKey) error {
	pub, priv, err := volume.FrodoFromSeed(frodoSeed)
	if err != nil {
		return err
	}
	id.mlkem1024, id.frodoSeed, id.frodo, id.frodoPub, id.slh = k, append([]byte{}, frodoSeed...), priv, pub, slh
	return nil
}

// Public returns the identity's public key
func (id *Identity) Public() PublicKey {
	p := PublicKey{X25519: id.x25519.PublicKey(), Ed25519: id.ed25519.Public().(ed25519.PublicKey), MLKEM: id.mlkem.EncapsulationKey()}
	if id.Upgraded() {
		p.MLKEM1024 = id.mlkem1024.EncapsulationKey()
		p.Frodo = id.frodoPub
		pub, _ := id.slh.PublicKey().MarshalBinary()
		p.SLH = pub
	}
	return p
}

// LegacyPublic is the identity's v3.0.0-style public key, which people on
// older versions can use
func (id *Identity) LegacyPublic() PublicKey {
	return PublicKey{X25519: id.x25519.PublicKey(), Ed25519: id.ed25519.Public().(ed25519.PublicKey), MLKEM: id.mlkem.EncapsulationKey()}
}

// Opener opens volumes encrypted to this identity, with the shared secrets of
// all contacts
func (id *Identity) Opener() volume.Identity {
	h := volume.HybridIdentity{X25519: id.x25519, MLKEM: id.mlkem}
	if id.Upgraded() {
		h.MLKEM1024, h.Frodo = id.mlkem1024, id.frodo
	}
	for _, c := range id.Contacts {
		if c.PSK != nil {
			h.PSKs = append(h.PSKs, c.PSK)
		}
	}
	return h
}

// Signer signs volumes as this identity: Ed25519 + SLH-DSA once upgraded
func (id *Identity) Signer() *volume.Signer {
	return &volume.Signer{Key: id.ed25519, SLH: id.slh}
}

// TrustedSigners lists the identity's contacts, and the identity itself as
// "you", for checking signatures
func (id *Identity) TrustedSigners() []volume.TrustedSigner {
	ts := []volume.TrustedSigner{{Name: "you", Key: id.Public().Ed25519, SLH: id.Public().SLH}}
	for _, c := range id.Contacts {
		ts = append(ts, volume.TrustedSigner{Name: c.Name, Key: c.Key.Ed25519, SLH: c.Key.SLH})
	}
	// CNSA 2.0 mode signers are identified by their ML-DSA-87 key alone
	if id.cnsa != nil {
		ts = append(ts, volume.TrustedSigner{Name: "you", MLDSA: id.CNSAPublic().MLDSA})
	}
	for _, c := range id.CNSAContacts {
		ts = append(ts, volume.TrustedSigner{Name: c.Name, MLDSA: c.Key.MLDSA})
	}
	return ts
}

// AddContact adds or renames a contact. Names are one line, at most 64 bytes.
// If the key is an upgraded version of an existing contact's key (same legacy
// parts), that contact is upgraded in place and keeps its shared secret; the
// result says so.
func (id *Identity) AddContact(name string, key PublicKey) error {
	_, err := id.AddContactNote(name, key)
	return err
}

// AddContactNote is AddContact that also reports whether it upgraded an
// existing contact's key
func (id *Identity) AddContactNote(name string, key PublicKey) (upgraded bool, err error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 || strings.ContainsAny(name, "\r\n") {
		return false, errors.New("enter a name of up to 64 characters")
	}
	if key.Equal(id.Public()) || key.Equal(id.LegacyPublic()) {
		return false, errors.New("that's your own key")
	}
	for i, c := range id.Contacts {
		if c.Key.Equal(key) {
			id.Contacts[i].Name = name
			return false, nil
		}
		if key.Upgraded() && !c.Key.Upgraded() && c.Key.sameLegacyKey(key) {
			id.Contacts[i].Key = key
			id.Contacts[i].Name = name
			return true, nil
		}
		if !key.Upgraded() && c.Key.Upgraded() && c.Key.sameLegacyKey(key) {
			return false, errors.New("you already have that person's upgraded key")
		}
	}
	id.Contacts = append(id.Contacts, Contact{Name: name, Key: key})
	return false, nil
}

// RemoveContact removes the contact at index i
func (id *Identity) RemoveContact(i int) {
	if i >= 0 && i < len(id.Contacts) {
		id.Contacts = append(id.Contacts[:i], id.Contacts[i+1:]...)
	}
}

// ---------- Shared secrets ----------

// NewPSK generates a pre-shared secret
func NewPSK() []byte {
	b := make([]byte, volume.PSKSize)
	if _, err := rand.Read(b); err != nil {
		panic(err) // the OS CSPRNG never fails on supported Windows versions
	}
	return b
}

// EncodePSK is the text form of a secret, as saved in a shared-secret file
func EncodePSK(psk []byte) string { return encode(pskHRP, psk) }

// PSKFileContent is what to save when handing a secret to a contact
func PSKFileContent(psk []byte) string {
	return "# ZeeCrypt shared secret. Give this file to ONE person, in person or on a USB stick.\n" +
		"# Never send it by the same channel as the volumes. Anyone holding it can open volumes made with it.\n" +
		EncodePSK(psk) + "\n"
}

// ParsePSK reads a shared secret from its text form or a saved file
func ParsePSK(s string) ([]byte, error) {
	if len(s) > 4096 {
		return nil, errors.New("not a ZeeCrypt shared secret")
	}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		hrp, b, err := decode(line)
		if err != nil || hrp != pskHRP || len(b) != volume.PSKSize {
			return nil, errors.New("not a ZeeCrypt shared secret")
		}
		return b, nil
	}
	return nil, errors.New("not a ZeeCrypt shared secret")
}

// SetPSK attaches a shared secret to contact i (nil removes it)
func (id *Identity) SetPSK(i int, psk []byte) error {
	if i < 0 || i >= len(id.Contacts) {
		return errors.New("no such contact")
	}
	if psk != nil && len(psk) != volume.PSKSize {
		return errors.New("a shared secret is 32 bytes")
	}
	if psk == nil {
		id.Contacts[i].PSK = nil
		return nil
	}
	id.Contacts[i].PSK = append([]byte{}, psk...)
	return nil
}

// ---------- Identity file ----------

// marshal is the identity file's plaintext:
//
//	# ZeeCrypt identity
//	# format: 1                       (2 once upgraded or a contact has a shared secret)
//	# created: 2026-11-13T10:00:00Z
//	# fingerprint: ABCD-...
//	ZEECRYPT-SECRET-KEY-1…            X25519 | Ed25519 seed | ML-KEM-768 seed
//	ZEECRYPT-SECRET-KEY-PQ-1…         (upgraded) ML-KEM-1024 seed | FrodoKEM seed | SLH-DSA key
//	contact: <legacy public key> <name>
//	contact2: <public key> <shared secret or -> <name>
//
// Format 1 is exactly what v3.0.0 writes and reads. Anything using newer
// features is format 2 and makes v3.0.0 refuse the file, rather than load it
// and lose the new keys on the next save.
func (id *Identity) marshal() []byte {
	format := 1
	if id.Upgraded() {
		format = currentFormat
	}
	for _, c := range id.Contacts {
		if c.PSK != nil || c.Key.Upgraded() {
			format = currentFormat
		}
	}
	if id.cnsa != nil || len(id.CNSAContacts) > 0 {
		format = cnsaFormat
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "# ZeeCrypt identity\n# format: %d\n# created: %s\n", format, id.Created.Format(time.RFC3339))
	if format == 1 {
		fmt.Fprintf(&b, "# public key: %s\n", id.Public())
	} else {
		fmt.Fprintf(&b, "# fingerprint: %s\n", id.Public().Fingerprint())
	}
	secret := append(append(append([]byte{}, id.x25519.Bytes()...), id.ed25519.Seed()...), id.mlkem.Bytes()...)
	fmt.Fprintf(&b, "%s\n", encode(secretHRP, secret))
	if id.Upgraded() {
		slh, _ := id.slh.MarshalBinary()
		pq := append(append(append([]byte{}, id.mlkem1024.Bytes()...), id.frodoSeed...), slh...)
		fmt.Fprintf(&b, "%s\n", encode(secretPQHRP, pq))
	}
	if id.cnsa != nil {
		seed := append(id.cnsa.kem.Bytes(), id.cnsa.dsaSeed[:]...)
		fmt.Fprintf(&b, "%s\n", encode(secretCNSAHRP, seed))
	}
	for _, c := range id.CNSAContacts {
		psk := "-"
		if c.PSK != nil {
			psk = EncodePSK(c.PSK)
		}
		fmt.Fprintf(&b, "contactcnsa: %s %s %s\n", c.Key, psk, c.Name)
	}
	for _, c := range id.Contacts {
		if c.PSK == nil && !c.Key.Upgraded() {
			fmt.Fprintf(&b, "contact: %s %s\n", c.Key, c.Name)
			continue
		}
		psk := "-"
		if c.PSK != nil {
			psk = EncodePSK(c.PSK)
		}
		fmt.Fprintf(&b, "contact2: %s %s %s\n", c.Key, psk, c.Name)
	}
	return b.Bytes()
}

var errDamaged = errors.New("the identity file is damaged")

func unmarshal(data []byte) (*Identity, error) {
	var id *Identity
	var created time.Time
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 512*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "":
		case strings.HasPrefix(line, "# created: "):
			created, _ = time.Parse(time.RFC3339, strings.TrimPrefix(line, "# created: "))
		case strings.HasPrefix(line, "# format: "):
			n, err := strconv.Atoi(strings.TrimPrefix(line, "# format: "))
			if err != nil || n < 1 {
				return nil, errDamaged
			}
			if n > cnsaFormat {
				return nil, fmt.Errorf("this identity file is %w", ErrNewerFormat)
			}
		case strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, secretHRP+"1"):
			hrp, b, err := decode(line)
			if err != nil || hrp != strings.ToLower(secretHRP) || len(b) != secretKeySize {
				return nil, errDamaged
			}
			x, err := ecdh.X25519().NewPrivateKey(b[:32])
			if err != nil {
				return nil, err
			}
			k, err := mlkem.NewDecapsulationKey768(b[64:])
			if err != nil {
				return nil, err
			}
			id = &Identity{x25519: x, ed25519: ed25519.NewKeyFromSeed(b[32:64]), mlkem: k}
		case strings.HasPrefix(line, secretPQHRP+"1"):
			if id == nil || id.Upgraded() {
				return nil, errDamaged
			}
			hrp, b, err := decode(line)
			if err != nil || hrp != strings.ToLower(secretPQHRP) {
				return nil, errDamaged
			}
			if err := id.parseExtension(b); err != nil {
				return nil, err
			}
		case strings.HasPrefix(line, secretCNSAHRP+"1"):
			if id == nil || id.cnsa != nil {
				return nil, errDamaged
			}
			hrp, b, err := decode(line)
			if err != nil || hrp != strings.ToLower(secretCNSAHRP) {
				return nil, errDamaged
			}
			if err := id.parseCNSASecret(b); err != nil {
				return nil, err
			}
		case strings.HasPrefix(line, "contactcnsa: "):
			if id == nil {
				return nil, errDamaged
			}
			rest := strings.TrimPrefix(line, "contactcnsa: ")
			keyStr, rest, ok1 := strings.Cut(rest, " ")
			pskStr, name, ok2 := strings.Cut(rest, " ")
			if !ok1 || !ok2 {
				return nil, errDamaged
			}
			key, err := ParseCNSAPublicKey(keyStr)
			if err != nil {
				return nil, err
			}
			c := CNSAContact{Name: name, Key: key}
			if pskStr != "-" {
				if c.PSK, err = ParsePSK(pskStr); err != nil {
					return nil, errDamaged
				}
			}
			id.CNSAContacts = append(id.CNSAContacts, c)
		case strings.HasPrefix(line, "contact: "):
			if id == nil {
				return nil, errDamaged
			}
			keyStr, name, ok := strings.Cut(strings.TrimPrefix(line, "contact: "), " ")
			if !ok {
				return nil, errDamaged
			}
			key, err := ParsePublicKey(keyStr)
			if err != nil {
				return nil, err
			}
			id.Contacts = append(id.Contacts, Contact{Name: name, Key: key})
		case strings.HasPrefix(line, "contact2: "):
			if id == nil {
				return nil, errDamaged
			}
			rest := strings.TrimPrefix(line, "contact2: ")
			keyStr, rest, ok1 := strings.Cut(rest, " ")
			pskStr, name, ok2 := strings.Cut(rest, " ")
			if !ok1 || !ok2 {
				return nil, errDamaged
			}
			key, err := ParsePublicKey(keyStr)
			if err != nil {
				return nil, err
			}
			c := Contact{Name: name, Key: key}
			if pskStr != "-" {
				if c.PSK, err = ParsePSK(pskStr); err != nil {
					return nil, errDamaged
				}
			}
			id.Contacts = append(id.Contacts, c)
		default:
			// Not a line any version of this format writes: damaged, or from
			// a newer version
			return nil, errDamaged
		}
	}
	if err := sc.Err(); err != nil {
		return nil, errDamaged
	}
	if id == nil {
		return nil, errors.New("not a ZeeCrypt identity file")
	}
	id.Created = created
	return id, nil
}

func (id *Identity) parseExtension(b []byte) error {
	k1024Size := mlkem.SeedSize
	fSize := volume.FrodoSeedSize()
	if len(b) != k1024Size+fSize+volume.SLHPrivateKeySize() {
		return errDamaged
	}
	k, err := mlkem.NewDecapsulationKey1024(b[:k1024Size])
	if err != nil {
		return errDamaged
	}
	slh, err := volume.ParseSLHPrivate(b[k1024Size+fSize:])
	if err != nil {
		return errDamaged
	}
	if err := id.setExtension(k, b[k1024Size:k1024Size+fSize], slh); err != nil {
		return errDamaged
	}
	return nil
}

// Save writes the identity to 'path', encrypted with 'password' (paranoid
// mode, with Reed-Solomon so a few damaged bytes don't lose your key). The
// file is written to a temporary name and renamed, so a failed save never
// destroys an existing identity file.
func (id *Identity) Save(path string, password string) error {
	if password == "" {
		return errors.New("an identity needs a password")
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".zeecrypt-identity-*")
	if err != nil {
		return err
	}
	err = volume.Encrypt(tmp, bytes.NewReader(id.marshal()),
		[]volume.Recipient{volume.Password{Password: []byte(password)}},
		volume.EncryptOptions{Comments: "ZeeCrypt identity", Flags: volume.Flags{Paranoid: true, ReedSolomon: true}})
	if errC := tmp.Close(); err == nil {
		err = errC
	}
	if err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return nil
}

// ErrWrongPassword means the identity file didn't open with that password
var ErrWrongPassword = errors.New("wrong password for this identity")

// Load opens an identity file
func Load(path string, password string) (*Identity, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out bytes.Buffer
	_, err = volume.Decrypt(&limitedWriter{&out, maxIdentityFile}, f,
		[]volume.Identity{volume.Password{Password: []byte(password)}}, volume.DecryptOptions{})
	if errors.Is(err, volume.ErrIncorrect) {
		return nil, ErrWrongPassword
	}
	if errors.Is(err, volume.ErrNotV3) {
		return nil, errors.New("not a ZeeCrypt identity file")
	}
	if err != nil {
		return nil, err
	}
	return unmarshal(out.Bytes())
}

// limitedWriter stops a huge file posing as an identity from filling memory
type limitedWriter struct {
	w io.Writer
	n int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if len(p) > l.n {
		return 0, errors.New("not a ZeeCrypt identity file")
	}
	l.n -= len(p)
	return l.w.Write(p)
}
