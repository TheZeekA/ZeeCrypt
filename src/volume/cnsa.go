package volume

// CNSA 2.0 mode (format v3.02).
//
// An algorithm-compliant mode, not a validated one: every primitive is one
// the NSA's CNSA 2.0 suite names, and anything else is refused. It does NOT
// make ZeeCrypt a validated cryptographic module (FIPS 140-3), and nothing in
// the UI or docs may call it "NSA-approved". See docs/plans/cnsa2-mode.md.
//
// A v3.02 volume uses, for everything:
//
//	data            AES-256-CTR (chunk i: IV = i | 0^8), then
//	chunk tag       HMAC-SHA-384 truncated to 32 bytes, over i | last | ciphertext
//	subkeys         HKDF-SHA-384 from the file key
//	header MAC      HMAC-SHA-384 truncated to 32 bytes
//	key wrapping    AES-256-GCM (single-use key, so a zero nonce is safe)
//	recipients      ML-KEM-1024 alone (stanza 7), or with a pre-shared secret (8)
//	passwords       PBKDF2-HMAC-SHA-512, then HKDF-SHA-384 (stanza 9)
//	signatures      ML-DSA-87 alone (flags[4] = 1 means ML-DSA-87 in v3.02)
//	signed digest   SHA-384 over the chunk tags
//
// The layout is otherwise v3's, so every size is unchanged. Not allowed in a
// v3.02 volume: Serpent (paranoid), Argon2id, X25519, FrodoKEM, SLH-DSA,
// Ed25519, BLAKE2b, SHA-3, ChaCha20, FIDO2. A reader refuses a v3.02 volume
// holding any other stanza type, and a v3.00/v3.01 volume holding stanza types
// 7 to 9, so modes never mix.
//
// Stanza 7 body: ML-KEM-1024 ciphertext (1568) | AES-GCM wrapped file key (48)
// Stanza 8 body: the same, with the pre-shared secret also in the combiner
// Stanza 9 body: salt (32) | iterations (4, big endian) | wrapped file key (48)
//
// Combiner (stanzas 7, 8): HKDF-SHA-384(
//
//	ikm  = lp(shared secrets),
//	salt = SHA-384("zeecrypt v3 cnsa combiner" | stanza type | lp(ciphertext, recipient public key)),
//	info = label naming the suite)
//
// the same hash-everything construction as suites.go with SHA-384.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/pbkdf2"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"io"

	"golang.org/x/crypto/hkdf"
)

// VersionCNSA is the format version of CNSA 2.0 mode volumes. v3.0.0 and
// v3.1.0 refuse it with "needs a newer ZeeCrypt".
const VersionCNSA = "v3.02"

// Stanza types in CNSA 2.0 mode
const (
	StanzaCNSAKEM    byte = 7 // ML-KEM-1024
	StanzaCNSAKEMPSK byte = 8 // ML-KEM-1024 + pre-shared secret
	StanzaCNSAPass   byte = 9 // PBKDF2-HMAC-SHA-512 password (+ keyfiles)
)

const (
	labelSuite7 = "zeecrypt v3 suite 7: mlkem1024 (cnsa 2.0)"
	labelSuite8 = "zeecrypt v3 suite 8: mlkem1024+psk (cnsa 2.0)"
	labelSuite9 = "zeecrypt v3 suite 9: pbkdf2-hmac-sha512 password (cnsa 2.0)"

	// DefaultPBKDF2Iterations is what new CNSA password stanzas use: about two
	// seconds on a current desktop core. PBKDF2 is far cheaper for a GPU
	// attacker than Argon2id, so a CNSA volume wants a long password.
	DefaultPBKDF2Iterations = 3_000_000
	// Bounds on a stanza's iteration count when reading. The floor stops a
	// crafted stanza weakening the wrap; the ceiling stops one hanging the app.
	minPBKDF2Iterations = 600_000
	maxPBKDF2Iterations = 50_000_000

	cnsaKEMBodySize  = mlkem.CiphertextSize1024 + 32 + 16
	cnsaPassBodySize = 32 + 4 + 32 + 16
)

var errCNSAParams = errors.New("CNSA 2.0 mode volumes can't use paranoid mode")

// isCNSAStanza reports whether a stanza type belongs to CNSA 2.0 mode
func isCNSAStanza(t byte) bool { return t >= StanzaCNSAKEM && t <= StanzaCNSAPass }

// checkModeStanzas refuses stanzas of the other mode
func checkModeStanzas(cnsa bool, stanzas []Stanza) error {
	for _, s := range stanzas {
		if isCNSAStanza(s.Type) != cnsa {
			return ErrHeaderDamaged
		}
	}
	return nil
}

func hkdf384(ikm, salt []byte, info string, n int) []byte {
	k := make([]byte, n)
	if _, err := io.ReadFull(hkdf.New(sha512.New384, ikm, salt, []byte(info)), k); err != nil {
		panic(err) // can't happen: well under HKDF's output limit
	}
	return k
}

// cnsaWrapKey is the CNSA combiner above
func cnsaWrapKey(stanzaType byte, label string, secrets, public [][]byte) []byte {
	t := sha512.New384()
	t.Write([]byte("zeecrypt v3 cnsa combiner"))
	t.Write([]byte{stanzaType})
	t.Write(lp(public...))
	return hkdf384(lp(secrets...), t.Sum(nil), label, 32)
}

// gcmSeal and gcmOpen wrap a file key under a single-use key; the stanza type
// is associated data
func gcmSeal(key, plain []byte, aad string) []byte {
	return newGCM(key).Seal(nil, make([]byte, 12), plain, []byte(aad))
}

func gcmOpen(key, sealed []byte, aad string) ([]byte, bool) {
	p, err := newGCM(key).Open(nil, make([]byte, 12), sealed, []byte(aad))
	return p, err == nil
}

func newGCM(key []byte) cipher.AEAD {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return g
}

func stanzaAAD(t byte) string { return "stanza " + string('0'+t) }

func openFileKey(key, wrapped []byte, t byte) ([]byte, bool) {
	fk, ok := gcmOpen(key, wrapped, stanzaAAD(t))
	return fk, ok && len(fk) == 32
}

// ---------- keys, MAC and cipher in CNSA mode ----------

func deriveKeysCNSA(fileKey, hkdfSalt []byte) keys {
	d := func(info string) []byte { return hkdf384(fileKey, hkdfSalt, info, 32) }
	return keys{
		cnsa:     true,
		header:   d("zeecrypt v3 header"),
		cipher:   d("zeecrypt v3 cipher"),
		chunkMAC: d("zeecrypt v3 chunk mac"),
	}
}

// mac384 is HMAC-SHA-384 truncated to 32 bytes
func mac384(key []byte, parts ...[]byte) []byte {
	m := hmac.New(sha512.New384, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)[:tagSize]
}

func aesCTR(key []byte, i uint64, dst, src []byte) {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	iv := make([]byte, 16)
	binary.BigEndian.PutUint64(iv, i)
	cipher.NewCTR(b, iv).XORKeyStream(dst, src)
}

// ---------- Recipients ----------

// CNSARecipient encrypts to an ML-KEM-1024 public key. With a PSK it makes a
// stanza 8, which only someone holding the same secret can open.
type CNSARecipient struct {
	MLKEM *mlkem.EncapsulationKey1024
	PSK   []byte // PSKSize bytes, or nil
}

func (r CNSARecipient) Wrap(fileKey []byte, f Flags) (Stanza, error) {
	if !f.CNSA {
		return Stanza{}, errors.New("this recipient needs CNSA 2.0 mode")
	}
	shared, ct := r.MLKEM.Encapsulate()
	typ, label, secrets := StanzaCNSAKEM, labelSuite7, [][]byte{shared}
	if r.PSK != nil {
		if len(r.PSK) != PSKSize {
			return Stanza{}, errBadPSK
		}
		typ, label, secrets = StanzaCNSAKEMPSK, labelSuite8, append(secrets, r.PSK)
	}
	k := cnsaWrapKey(typ, label, secrets, [][]byte{ct, r.MLKEM.Bytes()})
	return Stanza{Type: typ, Body: append(append([]byte{}, ct...), gcmSeal(k, fileKey, stanzaAAD(typ))...)}, nil
}

// CNSAIdentity is the matching private key
type CNSAIdentity struct {
	MLKEM1024 *mlkem.DecapsulationKey1024
	PSKs      [][]byte
}

func (id CNSAIdentity) Unwrap(stanzas []Stanza, _ Flags) ([]byte, error) {
	if id.MLKEM1024 == nil {
		return nil, ErrIncorrect
	}
	pub := id.MLKEM1024.EncapsulationKey().Bytes()
	for _, s := range stanzas {
		if (s.Type != StanzaCNSAKEM && s.Type != StanzaCNSAKEMPSK) || len(s.Body) != cnsaKEMBodySize {
			continue
		}
		ct, wrapped := s.Body[:mlkem.CiphertextSize1024], s.Body[mlkem.CiphertextSize1024:]
		shared, err := id.MLKEM1024.Decapsulate(ct)
		if err != nil {
			continue
		}
		public := [][]byte{ct, pub}
		if s.Type == StanzaCNSAKEM {
			if fk, ok := openFileKey(cnsaWrapKey(s.Type, labelSuite7, [][]byte{shared}, public), wrapped, s.Type); ok {
				return fk, nil
			}
			continue
		}
		for _, psk := range id.PSKs {
			if len(psk) != PSKSize {
				continue
			}
			k := cnsaWrapKey(s.Type, labelSuite8, [][]byte{shared, psk}, public)
			if fk, ok := openFileKey(k, wrapped, s.Type); ok {
				return fk, nil
			}
		}
	}
	return nil, ErrIncorrect
}

// ---------- Password ----------

// PasswordCNSA opens or creates a stanza 9. Iterations is used when wrapping
// (zero means DefaultPBKDF2Iterations); reading uses the stanza's own count.
type PasswordCNSA struct {
	Password   []byte
	KeyfileKey []byte // 32 bytes, or nil without keyfiles
	Iterations int
}

func (p PasswordCNSA) wrapKey(salt []byte, iterations int) ([]byte, error) {
	dk, err := pbkdf2.Key(sha512.New, string(p.Password), salt, iterations, 64)
	if err != nil {
		return nil, err
	}
	kf := p.KeyfileKey
	if kf == nil {
		kf = make([]byte, 32)
	}
	return hkdf384(append(dk, kf...), salt, labelSuite9, 32), nil
}

func (p PasswordCNSA) Wrap(fileKey []byte, f Flags) (Stanza, error) {
	if !f.CNSA {
		return Stanza{}, errors.New("this password needs CNSA 2.0 mode")
	}
	n := p.Iterations
	if n == 0 {
		n = DefaultPBKDF2Iterations
	}
	if n < minPBKDF2Iterations || n > maxPBKDF2Iterations {
		return Stanza{}, errors.New("PBKDF2 iteration count out of range")
	}
	salt := randBytes(32)
	k, err := p.wrapKey(salt, n)
	if err != nil {
		return Stanza{}, err
	}
	body := append([]byte{}, salt...)
	body = binary.BigEndian.AppendUint32(body, uint32(n))
	return Stanza{Type: StanzaCNSAPass, Body: append(body, gcmSeal(k, fileKey, stanzaAAD(StanzaCNSAPass))...)}, nil
}

func (p PasswordCNSA) Unwrap(stanzas []Stanza, _ Flags) ([]byte, error) {
	for _, s := range stanzas {
		if s.Type != StanzaCNSAPass || len(s.Body) != cnsaPassBodySize {
			continue
		}
		n := int(binary.BigEndian.Uint32(s.Body[32:36]))
		if n < minPBKDF2Iterations || n > maxPBKDF2Iterations {
			continue
		}
		k, err := p.wrapKey(s.Body[:32], n)
		if err != nil {
			continue
		}
		if fk, ok := openFileKey(k, s.Body[36:], StanzaCNSAPass); ok {
			return fk, nil
		}
	}
	return nil, ErrIncorrect
}
