package volume

// Sender signatures (minisign/Kryptor style).
//
// A signed volume has a fixed-size signature block right after the header
// block. The block is encrypted under the file key, so only people who can
// open the volume learn who signed it. Two kinds exist:
//
// Legacy (flags[4] = 1, format v3.00, Ed25519 only). Plaintext: the signer's
// Ed25519 public key (32) and a signature (64) over
//
//	"zeecrypt v3 signature" | header MAC | SHA3-256(every chunk tag, in order)
//
// On disk: XChaCha20-Poly1305, zero-padded to 128 bytes, Reed-Solomon
// encoded as four 32-byte units.
//
// Hybrid (flags[4] = 2, format v3.01, signature suite 2: Ed25519 + SLH-DSA).
// Plaintext: suite (1) | Ed25519 public key (32) | Ed25519 signature (64) |
// SLH-DSA-SHAKE-128s public key (32) | SLH-DSA signature (7856). Both
// signatures cover
//
//	"zeecrypt v3 signature suite 2" | lp(Ed25519 key, SLH-DSA key) | header MAC | SHA3-256(every chunk tag)
//
// where lp is the length-prefixed encoding of suites.go. The volume counts as
// signed only if BOTH signatures verify; the signer's name is never shown
// otherwise. On disk: ChaCha20-Poly1305, zero-padded to a multiple of 32
// bytes, each 32-byte unit Reed-Solomon encoded.
//
// The header MAC covers every stanza, so a recipient can't re-encrypt the
// signed file to someone else and keep the signature (surreptitious
// forwarding); the chunk tags cover all the data.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base32"
	"hash"
	"io"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/sha3"
)

// SLHParams is the SLH-DSA parameter set for sender signatures: the small
// SHAKE variant at security category 1. Signing takes a moment (see
// Internals.md); the signature is 7,856 bytes.
const SLHParams = slhdsa.SHAKE_128s

const (
	sigPlainSize        = ed25519.PublicKeySize + ed25519.SignatureSize
	sigSealedSize       = sigPlainSize + chacha20poly1305.Overhead
	sigBlockEncodedSize = 128 / 32 * 96

	sigSuiteHybrid byte = 2
)

var (
	slhScheme   = SLHParams.Scheme()
	slhPubSize  = slhScheme.PublicKeySize()
	slhSigSize  = slhScheme.SignatureSize()
	hybridPlain = 1 + ed25519.PublicKeySize + ed25519.SignatureSize + slhPubSize + slhSigSize
	hybridSeal  = hybridPlain + chacha20poly1305.Overhead
	hybridUnits = (hybridSeal + 31) / 32
)

// CNSA 2.0 mode (v3.02, flags[4] = 1): suite (1) | ML-DSA-87 public key
// (2592) | ML-DSA-87 signature (4627), sealed with AES-256-GCM and padded and
// Reed-Solomon encoded like the hybrid block. The signature covers
//
//	"zeecrypt v3 signature suite 3" | lp(public key) | header MAC | SHA-384(every chunk tag)
const (
	sigSuiteMLDSA   byte = 3
	cnsaSigPlain         = 1 + mldsa87.PublicKeySize + mldsa87.SignatureSize
	cnsaSigSeal          = cnsaSigPlain + 16
	cnsaSigUnits         = (cnsaSigSeal + 31) / 32
	cnsaSigAAD           = "signature suite 3"
	mldsaContextString   = "zeecrypt v3 sender signature"
)

// sigBlockSize is the signature block's size on disk
func sigBlockSize(f Flags) int {
	if f.CNSA {
		return cnsaSigUnits * 96
	}
	if f.HybridSig {
		return hybridUnits * 96
	}
	return sigBlockEncodedSize
}

// Signer signs volumes with an Ed25519 key, and with an SLH-DSA key too if
// SLH is set (a hybrid signature, which needs ZeeCrypt 3.1 to read)
type Signer struct {
	Key ed25519.PrivateKey
	SLH *slhdsa.PrivateKey
	// MLDSA signs CNSA 2.0 mode volumes (and only those); Key and SLH are
	// not used with it
	MLDSA *mldsa87.PrivateKey
}

func (s *Signer) hybrid() bool { return s != nil && s.SLH != nil }
func (s *Signer) cnsa() bool   { return s != nil && s.MLDSA != nil }

// TrustedSigner is a known sender. SLH is the sender's SLH-DSA public key
// (nil for a legacy contact who only has an Ed25519 key).
type TrustedSigner struct {
	Name string
	Key  ed25519.PublicKey
	SLH  []byte
	// MLDSA is the sender's ML-DSA-87 public key, for CNSA 2.0 mode volumes
	MLDSA []byte
}

// SignatureStatus is what Decrypt found
type SignatureStatus struct {
	Signed bool
	// Hybrid: an Ed25519 + SLH-DSA signature. Signed && !Hybrid is a legacy
	// Ed25519-only signature.
	Hybrid bool
	// Valid: the signature matches this volume's contents. For a hybrid
	// signature, both signatures verified.
	Valid bool
	// Key is the signer's Ed25519 public key, and SLHKey the SLH-DSA one
	// (hybrid), set only when Valid
	Key    ed25519.PublicKey
	SLHKey []byte
	// CNSA: an ML-DSA-87 signature on a CNSA 2.0 mode volume; MLDSAKey is the
	// signer's public key (when Valid). Key and SLHKey are not set.
	CNSA     bool
	MLDSAKey []byte
	// Name is the TrustedSigner's name, if the key is a trusted one (only
	// when Valid)
	Name string
	// DowngradedFrom is set for a valid legacy (Ed25519-only) signature whose
	// key belongs to a trusted signer that also has an SLH-DSA key. Such a
	// signer signs with both, so an Ed25519-only signature in their name is
	// either from before they upgraded, or a forgery by someone who broke
	// Ed25519. It is never reported as theirs (Name stays empty).
	DowngradedFrom string
}

// Fingerprint is a short, readable form of an Ed25519 signing key, for
// comparing over another channel (e.g. reading it out on a call). Legacy
// signatures use it.
func Fingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return groupBase32(sum[:10])
}

// SigningFingerprint identifies a signer: the legacy fingerprint for an
// Ed25519 key alone, or a fingerprint over both keys of a hybrid signer
func SigningFingerprint(ed ed25519.PublicKey, slh []byte) string {
	if len(slh) == 0 {
		return Fingerprint(ed)
	}
	return FingerprintV2("signing", ed, slh)
}

// SigningFingerprintCNSA identifies a CNSA 2.0 mode signer by their ML-DSA-87
// public key
func SigningFingerprintCNSA(mldsaPub []byte) string {
	return FingerprintV2("cnsa signing", mldsaPub)
}

// FingerprintV2 is a 128-bit fingerprint over every part given, labelled and
// length-prefixed so no two different sets of parts collide
func FingerprintV2(label string, parts ...[]byte) string {
	h := sha3.New256()
	h.Write([]byte("zeecrypt fingerprint v2 "))
	h.Write([]byte(label))
	h.Write(lp(parts...))
	return groupBase32(h.Sum(nil)[:16])
}

func groupBase32(b []byte) string {
	s := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)
	var groups []string
	for i := 0; i < len(s); i += 4 {
		groups = append(groups, s[i:min(i+4, len(s))])
	}
	return strings.Join(groups, "-")
}

type tagHasher struct{ h hash.Hash }

func newTagHasher(cnsa bool) *tagHasher {
	if cnsa {
		return &tagHasher{sha512.New384()}
	}
	return &tagHasher{sha3.New256()}
}
func (t *tagHasher) add(tag []byte) { t.h.Write(tag) }
func (t *tagHasher) sum() []byte    { return t.h.Sum(nil) }

func signedMessage(mac, tagsHash []byte) []byte {
	msg := []byte("zeecrypt v3 signature")
	msg = append(msg, mac...)
	return append(msg, tagsHash...)
}

func signedMessageHybrid(edPub, slhPub, mac, tagsHash []byte) []byte {
	msg := []byte("zeecrypt v3 signature suite 2")
	msg = append(msg, lp(edPub, slhPub)...)
	msg = append(msg, mac...)
	return append(msg, tagsHash...)
}

// slhContext separates SLH-DSA signatures made here from any other use of
// the same key
var slhContext = []byte("zeecrypt v3 sender signature")

func signedMessageCNSA(pub, mac, tagsHash []byte) []byte {
	msg := []byte("zeecrypt v3 signature suite 3")
	msg = append(msg, lp(pub)...)
	msg = append(msg, mac...)
	return append(msg, tagsHash...)
}

func sigKey(k keys) []byte {
	if k.cnsa {
		return hkdf384(k.header, nil, "zeecrypt v3 signature block", 32)
	}
	key := make([]byte, 32)
	// derived from the header key so it's bound to the same file key
	if _, err := io.ReadFull(hkdf.New(sha3.New256, k.header, nil, []byte("zeecrypt v3 signature block")), key); err != nil {
		panic(err)
	}
	return key
}

func rsUnits(padded []byte) []byte {
	var out []byte
	for i := 0; i < len(padded); i += 32 {
		out = append(out, rsEncode(rs32, padded[i:i+32])...)
	}
	return out
}

func (s *Signer) signCNSA(k keys, mac, tagsHash []byte) ([]byte, error) {
	pub := s.MLDSA.Public().(*mldsa87.PublicKey).Bytes()
	sig := make([]byte, mldsa87.SignatureSize)
	if err := mldsa87.SignTo(s.MLDSA, signedMessageCNSA(pub, mac, tagsHash), []byte(mldsaContextString), true, sig); err != nil {
		return nil, err
	}
	plain := append(append([]byte{sigSuiteMLDSA}, pub...), sig...)
	sealed := gcmSeal(sigKey(k), plain, cnsaSigAAD)
	padded := make([]byte, cnsaSigUnits*32)
	copy(padded, sealed)
	return rsUnits(padded), nil
}

func (s *Signer) sign(k keys, mac, tagsHash []byte) ([]byte, error) {
	if k.cnsa {
		return s.signCNSA(k, mac, tagsHash)
	}
	aead, err := chacha20poly1305.New(sigKey(k))
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	if !s.hybrid() {
		sig := ed25519.Sign(s.Key, signedMessage(mac, tagsHash))
		plain := append(append([]byte{}, s.Key.Public().(ed25519.PublicKey)...), sig...)
		sealed := aead.Seal(nil, nonce, plain, []byte("signature"))
		padded := make([]byte, 128)
		copy(padded, sealed)
		return rsUnits(padded), nil
	}

	edPub := s.Key.Public().(ed25519.PublicKey)
	slhPub, err := s.SLH.PublicKey().MarshalBinary()
	if err != nil {
		return nil, err
	}
	msg := signedMessageHybrid(edPub, slhPub, mac, tagsHash)
	slhSig, err := slhdsa.SignRandomized(s.SLH, rand.Reader, slhdsa.NewMessage(msg), slhContext)
	if err != nil {
		return nil, err
	}
	if len(slhPub) != slhPubSize || len(slhSig) != slhSigSize {
		return nil, io.ErrUnexpectedEOF // can't happen: SLHParams is fixed
	}
	plain := []byte{sigSuiteHybrid}
	plain = append(plain, edPub...)
	plain = append(plain, ed25519.Sign(s.Key, msg)...)
	plain = append(plain, slhPub...)
	plain = append(plain, slhSig...)
	sealed := aead.Seal(nil, nonce, plain, []byte("signature suite 2"))
	padded := make([]byte, hybridUnits*32)
	copy(padded, sealed)
	return rsUnits(padded), nil
}

func decodeUnits(raw []byte) []byte {
	var padded []byte
	for i := 0; i+96 <= len(raw); i += 96 {
		d, _ := rsDecode(rs32, raw[i:i+96])
		padded = append(padded, d...)
	}
	return padded
}

func checkSignature(h *Header, k keys, tagsHash []byte, trusted []TrustedSigner) SignatureStatus {
	if !h.Flags.Signed {
		return SignatureStatus{}
	}
	if h.Flags.CNSA {
		return checkSignatureCNSA(h, k, tagsHash, trusted)
	}
	st := SignatureStatus{Signed: true, Hybrid: h.Flags.HybridSig}
	padded := decodeUnits(h.sigBlock)
	aead, err := chacha20poly1305.New(sigKey(k))
	if err != nil {
		return st
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)

	if !h.Flags.HybridSig {
		if len(padded) < sigSealedSize {
			return st
		}
		plain, err := aead.Open(nil, nonce, padded[:sigSealedSize], []byte("signature"))
		if err != nil || len(plain) != sigPlainSize {
			return st
		}
		pub := ed25519.PublicKey(plain[:ed25519.PublicKeySize])
		if !ed25519.Verify(pub, signedMessage(h.MAC, tagsHash), plain[ed25519.PublicKeySize:]) {
			return st
		}
		st.Valid, st.Key = true, pub
		for _, t := range trusted {
			if !t.Key.Equal(pub) {
				continue
			}
			if len(t.SLH) != 0 {
				// A signer known to have an SLH-DSA key signs with both, so an
				// Ed25519-only signature in their name is a downgrade: don't
				// show their name for it
				if st.DowngradedFrom == "" {
					st.DowngradedFrom = t.Name
				}
				continue
			}
			st.Name = t.Name
			break
		}
		return st
	}

	if len(padded) < hybridSeal {
		return st
	}
	plain, err := aead.Open(nil, nonce, padded[:hybridSeal], []byte("signature suite 2"))
	if err != nil || len(plain) != hybridPlain || plain[0] != sigSuiteHybrid { // unknown suite: not valid
		return st
	}
	p := plain[1:]
	edPub := ed25519.PublicKey(p[:ed25519.PublicKeySize])
	edSig := p[ed25519.PublicKeySize : ed25519.PublicKeySize+ed25519.SignatureSize]
	p = p[ed25519.PublicKeySize+ed25519.SignatureSize:]
	slhPubBytes, slhSig := p[:slhPubSize], p[slhPubSize:]
	slhPub := slhdsa.PublicKey{ID: SLHParams}
	if slhPub.UnmarshalBinary(slhPubBytes) != nil {
		return st
	}
	msg := signedMessageHybrid(edPub, slhPubBytes, h.MAC, tagsHash)
	// Evaluate both before deciding, so timing doesn't say which failed
	okEd := ed25519.Verify(edPub, msg, edSig)
	okSLH := slhdsa.Verify(&slhPub, slhdsa.NewMessage(msg), slhSig, slhContext)
	if !okEd || !okSLH {
		return st
	}
	st.Valid, st.Key, st.SLHKey = true, edPub, append([]byte{}, slhPubBytes...)
	for _, t := range trusted {
		if t.Key.Equal(edPub) && len(t.SLH) == slhPubSize && subtle.ConstantTimeCompare(t.SLH, slhPubBytes) == 1 {
			st.Name = t.Name
			break
		}
	}
	return st
}

func checkSignatureCNSA(h *Header, k keys, tagsHash []byte, trusted []TrustedSigner) SignatureStatus {
	st := SignatureStatus{Signed: true, CNSA: true}
	padded := decodeUnits(h.sigBlock)
	if len(padded) < cnsaSigSeal {
		return st
	}
	plain, ok := gcmOpen(sigKey(k), padded[:cnsaSigSeal], cnsaSigAAD)
	if !ok || len(plain) != cnsaSigPlain || plain[0] != sigSuiteMLDSA {
		return st
	}
	pubBytes := plain[1 : 1+mldsa87.PublicKeySize]
	sig := plain[1+mldsa87.PublicKeySize:]
	var pub mldsa87.PublicKey
	if pub.UnmarshalBinary(pubBytes) != nil {
		return st
	}
	if !mldsa87.Verify(&pub, signedMessageCNSA(pubBytes, h.MAC, tagsHash), []byte(mldsaContextString), sig) {
		return st
	}
	st.Valid, st.MLDSAKey = true, append([]byte{}, pubBytes...)
	for _, t := range trusted {
		if len(t.MLDSA) == len(pubBytes) && subtle.ConstantTimeCompare(t.MLDSA, pubBytes) == 1 {
			st.Name = t.Name
			break
		}
	}
	return st
}
