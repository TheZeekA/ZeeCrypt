# Internals
If you're wondering about how ZeeCrypt handles cryptography, you've come to the right place! This page contains the technical details about the cryptographic algorithms and parameters used, as well as how cryptographic values are stored in the header format.

# Core Cryptography
ZeeCrypt uses the following cryptographic primitives:
- XChaCha20 (cascaded with Serpent in counter mode for paranoid mode)
- Keyed-BLAKE2b for normal mode, HMAC-SHA3 for paranoid mode (256-bit key, 512-bit digest)
- HKDF-SHA3 for deriving a subkey for the MAC above, a key for Serpent, and a subkey for the header HMAC below
- Argon2id:
    - Normal mode: 4 passes, 1 GiB memory, 4 threads
    - Paranoid mode: 8 passes, 1 GiB memory, 8 threads

All primitives used are from the well-known [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto) module.

# Volume Format v3
Since v3.0.0, new volumes use format v3 (`src/volume`). Volumes in the older formats still open (see "Header Format (v2)" below), but older versions of ZeeCrypt can't open v3 volumes.

**A random file key.** The data is encrypted under a random 32-byte file key, not directly under the password. The header holds one or more *stanzas*, each of which wraps the file key for one way of opening the volume (the design of [age](https://age-encryption.org)). Decryption tries each stanza until one opens; no key IDs are stored. Stanza types:
- **Password** (type 1): Argon2id(password) with the same parameters as before (4 passes / 1 GiB / 4 threads, or 8 / 1 GiB / 8 in paranoid mode), combined with the keyfile key if keyfiles are used, through HKDF-SHA3. The file key is wrapped with ChaCha20-Poly1305 under that key. Body: Argon2 salt (16) | wrapped key (48).
- **Recipient** (type 2): see "Public-Key Recipients" below. **FIDO2** (type 3): see "Hardware Keys" below.
- **Types 4 to 6** (format v3.01, **experimental**): recipient suites with a pre-shared secret and/or a third KEM, see "Suites added in v3.01".

A stanza type is the suite ID. A reader that knows none of a volume's stanza types, or whose keys open none of them, reports "needs a newer ZeeCrypt" only when it met a type it doesn't know; otherwise the generic "no key opened the volume". Stanza bodies are capped at 1 MiB when parsing (the header block at 16 MiB, 4096 stanzas).

**Format version.** Volumes that only use v3.0.0 features are written as `v3.00`, which v3.0.0 reads. Anything newer (stanza types 4 to 6, hybrid signatures) is written as `v3.01`. A reader accepts exactly `v3.00` and `v3.01` and refuses any other `v3.NN` with "needs a newer ZeeCrypt" before reading further, so v3.0.0 rejects a v3.01 volume without writing output. The version string is covered by the header MAC.

**Keys.** HKDF-SHA3-256 (salt: a random 32-byte value in the header) derives from the file key: the header MAC key, the XChaCha20 key, the Serpent key and the chunk MAC key.

**Header MAC.** HMAC-SHA3-256 over the version, comments, flags and every stanza, each length-prefixed. Unlike v2, the comments are authenticated: they're still readable without the password, but can't be changed without detection. Stanzas can't be added, removed or reordered.

**Chunks (closes PCC-004).** The data is split into chunks of 1 MiB − 32 bytes of plaintext (1 MiB − 160 with Reed-Solomon). For chunk *i*:
```
ciphertext = XChaCha20(key, nonce = 0^16 | i)( Serpent-CTR(key, iv = i | 0^8)(plaintext) )   Serpent only in paranoid mode
tag        = MAC(i | last | ciphertext)          keyed BLAKE2b-256, or HMAC-SHA3-256 in paranoid mode
stored     = ciphertext | tag                    with Reed-Solomon: PKCS#7-padded to 128 bytes, then 128+8 encoded
```
Each chunk's tag is checked **before** it's decrypted or written, so damaged or modified data never reaches the output (unless "Force decrypt" is on). The *last* bit marks the final chunk, so a volume can't be cut short at a chunk boundary, and the index stops chunks being reordered. With Reed-Solomon, a chunk is first checked as stored and only repaired if that fails, so repair now happens per chunk instead of in a second pass over the whole file.

**Layout.** The first four fields are the same as v2, so comments and flags read the same way for every version:

| Encoded size | Decoded size | Description
| ------------ | ------------ | -----------
| 15           | 5            | Volume format version, "v3.00" or "v3.01"
| 15           | 5            | Length of comments, zero-padded to 5 bytes
| 3C           | C            | Comments
| 15           | 5            | Flags: paranoid, keyfiles, keyfile order, Reed-Solomon, signed (0 = no, 1 = Ed25519 signature, 2 = Ed25519 + SLH-DSA, v3.01 only; each other flag is 0 or 1)
| 15           | 5            | Header block length L (big-endian)
| 3·⌈L/32⌉·32  | L            | Header block, Reed-Solomon encoded in 32-byte units: HKDF salt (32), stanza count (2), stanzas (type 1, length 4, body), header MAC (32)
| 384 (1) or 24,096 (2) | 128 or 8,001 (padded to 8,032) | Signature block, only if signed (see "Sender Signatures"); its size is fixed by flags[4]
|              |              | Data chunks

Deniability works as before: the whole v3 volume is wrapped in a headerless XChaCha20 layer keyed by Argon2id(password).


# Public-Key Recipients
A volume can be encrypted to people's public keys instead of, or as well as, a password. Each person has an *identity*: a file holding their private keys, encrypted with their own password (as a v3 volume, paranoid mode with Reed-Solomon). Their public key, a `zeecrypt1…` string or `.pub` file, is safe to share.

A legacy public key bundles three keys: X25519 and ML-KEM-768 (to encrypt to you) and Ed25519 (to check your signatures). It's encoded as Bech32 with HRP `zeecrypt` (X25519 32 | Ed25519 32 | ML-KEM-768 1184), so a typo is caught by the checksum. An *upgraded* key (see "Upgraded identities") uses HRP `zeecryptpq`.

**Fingerprint.** Since v3.1 it is the first 128 bits of `SHA3-256("zeecrypt fingerprint v2 " | label | lp(every component key))` in base32, groups of four, where `lp` prefixes each item with its 4-byte big-endian length. The label is `legacy key` (X25519, Ed25519, ML-KEM-768) or `upgraded key` (those, then ML-KEM-1024, FrodoKEM-640, SLH-DSA), so swapping any component, or presenting a legacy key as an upgraded one, changes it. (v3.0.0 hashed only the Ed25519 key, 80 bits, which left the encryption keys unauthenticated by the fingerprint.) A volume's *signer* is shown by a signing fingerprint over the signing keys alone: the v3.0.0 fingerprint for an Ed25519 signature, `label "signing"` over (Ed25519, SLH-DSA) for a hybrid one. Compare fingerprints over another channel (a call, in person) before trusting a key you received.

**Recipient stanza** (type 2), hybrid so that it stays secure if either X25519 or ML-KEM is broken (X25519 alone would fall to a large quantum computer):
```
ephemeral X25519 key (32) | ML-KEM-768 ciphertext (1088) | wrapped file key (48)
wrap key = HKDF-SHA3-256(X25519 shared secret | ML-KEM shared secret,
                         salt = SHA3-256(ephemeral key | ciphertext | recipient's X25519 key | recipient's ML-KEM key),
                         info = "zeecrypt v3 recipient stanza")
```
Stanzas don't name their recipient: each recipient tries every stanza. Public-key volumes can't use deniability: its outer layer is opened with the password alone, which recipients don't have.

# Suites added in v3.01
**Experimental, unaudited.** Stanza types 4 to 6 (format v3.01). Suite 2 is unchanged.

| Type | Suite | Body |
| ---- | ----- | ---- |
| 4 | X25519 + ML-KEM-768 + pre-shared secret | ephemeral X25519 key (32) \| ML-KEM-768 ciphertext (1088) \| wrapped file key (48) = 1168 |
| 5 | X25519 + ML-KEM-1024 + FrodoKEM-640-SHAKE | ephemeral key (32) \| ML-KEM-1024 ciphertext (1568) \| FrodoKEM-640 ciphertext (9720) \| wrapped file key (48) = 11,368 |
| 6 | Suite 5 + pre-shared secret | same layout as 5 |

**Combiner** (one HKDF-SHA3-256 call; follows the generic "hash everything" KEM combiner rather than a new design, cf. NIST SP 800-227):
```
ikm  = lp(shared secrets, in order: X25519, ML-KEM, [FrodoKEM], [pre-shared secret])
salt = SHA3-256("zeecrypt v3 combiner" | stanza type | lp(ephemeral key, every KEM ciphertext,
                 recipient X25519 key, recipient ML-KEM key, [recipient FrodoKEM key]))
info = "zeecrypt v3 suite N: <components>"       (N = 4, 5, 6, exact strings in src/volume/suites.go)
```
`lp` prefixes every item with its 4-byte big-endian length. The wrapped file key is ChaCha20-Poly1305 under that 32-byte key with the stanza type as associated data. The suite ID is therefore bound in the salt, the info string and the associated data; relabelling a stanza, swapping a ciphertext or changing a public key yields a different key and the generic "no key opened the volume". Nothing is XORed, and no secret is used without the ciphertexts and public keys it came from.

**Pre-shared secret.** 32 random bytes generated by ZeeCrypt for one contact, an input to the combiner above and never stored in the volume or derivable from it. A reader tries every shared secret it holds (one per contact) against a type 4 or 6 stanza, after one decapsulation. A missing or wrong secret fails exactly like a wrong private key. The secret is exchanged as a file (`zeecryptpsk1…` Bech32 of the 32 bytes, with comment lines), written readable by the current user only.

**Selection.** There is no negotiation: the sender uses suite 5 or 6 if the recipient's key is upgraded, otherwise suite 2 or 4. A pre-shared secret selects the PSK variant.

**Libraries.** X25519, ML-KEM-768/1024 and ChaCha20-Poly1305 from Go's standard library and `golang.org/x/crypto`; FrodoKEM-640-SHAKE and SLH-DSA from Cloudflare's `circl` v1.6.5, pinned in `go.mod`. FrodoKEM-640 is security category 1: no maintained Go implementation of FrodoKEM-976/1344, Classic McEliece or HQC was available at category 3 or 5 when this was written. A stronger third KEM would be a new suite ID.

# CNSA 2.0 mode (v3.02)
**Experimental, unaudited, and not a validated module.** An algorithm-compliant mode: every primitive is one the NSA's CNSA 2.0 suite names, and anything else is refused. It does not make ZeeCrypt FIPS 140-3 validated, and nothing in the app or docs may call it approved or certified. The list of algorithms was taken from the published framework and has not been checked against the NSA's current FAQ or CNSSP 15 (see `docs/plans/cnsa2-mode.md`).

The layout is v3's, so every size is unchanged. The version label is `v3.02`; v3.0.0 and the v3.01 builds refuse it with "needs a newer ZeeCrypt". The mode is implied by the version label, which the header MAC covers, so it is not a flag byte.

| Part | CNSA 2.0 mode | Standard |
| ---- | ------------- | -------- |
| Data | AES-256-CTR, IV = chunk index (8, big endian) \| 0^8, key from the file key | XChaCha20 (+ Serpent-CTR) |
| Chunk tag | HMAC-SHA-384 truncated to 32 bytes over `i \| last \| ciphertext` | BLAKE2b-256 / HMAC-SHA3-256 |
| Subkeys | HKDF-SHA-384 (file key, header salt) | HKDF-SHA3-256 |
| Header MAC | HMAC-SHA-384 truncated to 32 bytes | HMAC-SHA3-256 |
| Key wrapping | AES-256-GCM, zero nonce (single-use key), stanza type as associated data | ChaCha20-Poly1305 |
| Signed digest | SHA-384 over the chunk tags | SHA3-256 |

Serpent ("Extra strong") is not allowed: a v3.02 header with `flags[0] = 1` is refused.

**Stanzas** (types 7 to 9; a v3.02 volume may hold only these, and a v3.00/v3.01 volume may not hold them, so modes never mix; `ReadHeader` refuses either as a damaged header):

| Type | Suite | Body |
| ---- | ----- | ---- |
| 7 | ML-KEM-1024 alone | ML-KEM-1024 ciphertext (1568) \| wrapped file key (32 + 16) = 1616 |
| 8 | ML-KEM-1024 + pre-shared secret | same layout as 7 |
| 9 | Password (+ keyfiles): PBKDF2-HMAC-SHA-512 | salt (32) \| iterations (4, big endian) \| wrapped file key (48) = 84 |

Combiner for 7 and 8: HKDF-SHA-384 with `ikm = lp(shared secrets)`, `salt = SHA-384("zeecrypt v3 cnsa combiner" | stanza type | lp(ciphertext, recipient key))` and `info` naming the suite (`src/volume/cnsa.go`). It is the same hash-everything construction as suites 4 to 6, with SHA-384, and is not hybrid: if ML-KEM-1024 fell, a stanza 7 would too. Stanza 8 keeps the volume secret in that case, as long as the shared secret stays secret.

Stanza 9: `PBKDF2-HMAC-SHA-512(password, salt, iterations, 64)` is joined with the keyfile key (32 zero bytes without keyfiles) and run through HKDF-SHA-384 (salt = the stanza salt, `info` = the suite name) to the wrap key. New stanzas use 3,000,000 iterations (about one second on a current core). A reader refuses a count below 600,000 or above 50,000,000 without running it: the floor stops a crafted stanza weakening the wrap, the ceiling stops one hanging the app. **PBKDF2 is far cheaper to attack on a GPU than Argon2id**; a CNSA 2.0 mode volume wants a long password, and the app says so.

**Signatures.** ML-DSA-87 alone (`flags[4] = 1` means ML-DSA-87 in a v3.02 volume). The block is AES-256-GCM sealed, padded to a multiple of 32 bytes and Reed-Solomon encoded like the hybrid block: suite byte 3 \| public key (2592) \| signature (4627). The signed message is `"zeecrypt v3 signature suite 3" | lp(public key) | header MAC | SHA-384(chunk tags)`, with the context string `"zeecrypt v3 sender signature"`. A signer is shown by name only if their ML-DSA-87 key is a contact's.

**Keys.** A separate key set in the identity file (format 3; older versions refuse it): ML-KEM-1024 seed (64) and ML-DSA-87 seed (32) on one `ZEECRYPT-SECRET-KEY-CNSA-1…` line, and `contactcnsa:` lines (`<public key> <shared secret or -> <name>`). The public key is Bech32 with HRP `zeecryptcnsa`: version (1) \| ML-KEM-1024 key (1568) \| ML-DSA-87 key (2592), shared as a file. It is independent of the standard keys, so adding it changes no existing key, fingerprint or contact; identity files without it are written exactly as before. The identity file itself is still protected with Argon2id and Serpent: it is a key store, not a CNSA 2.0 mode volume.

**Not in this mode:** FIDO2 security keys (their hmac-secret is SHA-256 based), hiding the file (its layer is ChaCha20 and Argon2id), Serpent. **Not implemented:** LMS/XMSS release signatures. CNSA 2.0 names LMS for signing software and firmware; release signatures stay Ed25519 + SLH-DSA, because no maintained Go LMS implementation was available and a hand-written one would be a larger risk than the algorithm choice.

# Upgraded identities
An identity is upgraded by generating ML-KEM-1024, FrodoKEM-640 and SLH-DSA-SHAKE-128s key pairs beside the existing keys, which are kept, so old volumes still open and the legacy public key still works for the legacy suites. An **upgraded public key** is Bech32 with HRP `zeecryptpq`, payload: version byte (1) | X25519 (32) | Ed25519 (32) | ML-KEM-768 (1184) | ML-KEM-1024 (1568) | FrodoKEM-640 (9616) | SLH-DSA (32), about 20 KB of text, so it is shared as a `.pub` file; parsing caps the input at 128 KiB and checks the exact decoded length. A newer key version is refused as "made by a newer version".

The **identity file** is a v3 volume (password, paranoid mode, Reed-Solomon) holding text lines:
```
# ZeeCrypt identity
# format: 1 or 2
# created: …
# public key: … (format 1) | # fingerprint: … (format 2)
ZEECRYPT-SECRET-KEY-1…        X25519 (32) | Ed25519 seed (32) | ML-KEM-768 seed (64)
ZEECRYPT-SECRET-KEY-PQ-1…     (upgraded) ML-KEM-1024 seed (64) | FrodoKEM seed (48) | SLH-DSA private key (64)
contact: <legacy public key> <name>
contact2: <public key> <shared secret or -> <name>
```
An identity that is not upgraded and has no shared secrets is written as format 1, exactly as v3.0.0 does (it also reads format 1). Anything else is format 2, which v3.0.0 refuses, rather than loading it and dropping the new keys on its next save. A `# format:` above 2 is refused as "made by a newer version"; any other unknown line is "damaged". Loading is capped at 32 MiB. Adding an upgraded key whose legacy parts equal an existing contact's key upgrades that contact in place, keeping its name and shared secret; the reverse (back to a legacy key) is refused.

# Re-wrapping
Possible because the data is encrypted under a random file key that stanzas merely wrap. `Rewrap` opens the volume with credentials that work, wraps the same file key for the new recipients, writes a new header (same HKDF salt, so every derived key and every data chunk stays valid; new header MAC; the lowest format version that holds the new stanzas) and copies the chunks unchanged. It writes to a temporary file and renames on success, never modifying the original. A sender signature covers the header MAC, which covers every stanza, so it can't survive and is dropped (the result says so). It doesn't check the data chunks (open the volume to do that), can't protect copies of the old volume that someone already holds, and doesn't apply to deniable volumes (no readable header) or split chunks (recombine first).

# Release Signatures
`ZeeCrypt.exe.sig` (and the MSI's) is human-readable text. **v1** (Ed25519 only): `zeecrypt-release-signature-v1`, `file:`, `version:`, `sha256:` lines, then `signature: <base64>`. **v2**: the same lines under `zeecrypt-release-signature-v2`, then `signature: <base64 Ed25519>` and `slhdsa-signature: <base64 SLH-DSA-SHAKE-192s>` (16,224 bytes, context `zeecrypt release signature`), both over the exact text above them, so both cover the version (rollback protection is unchanged). An updater that embeds an SLH-DSA key (`releaseSLHDSAKey`) accepts only a v2 file with both signatures valid and installs nothing otherwise; one that doesn't embed it checks v1 as before. The first release embedding the SLH-DSA key is signed v1, because the builds that update to it can't check SLH-DSA yet: it is trusted through Ed25519 alone. `.sig` files are read up to 64 KiB. The updater verifies, in order, the SHA-256 against the release notes, then the signature over (file name, version, that SHA-256); the keys are compiled into the app (`src/ZeeCrypt.go`).

# Sender Signatures
A volume can be signed with the sender's identity. A signed volume has a 128-byte signature block (384 bytes on disk) after the header block: the signer's Ed25519 public key and a signature over
```
"zeecrypt v3 signature" | header MAC | SHA3-256(every chunk tag, in order)
```
The header MAC covers every stanza and the chunk tags cover all the data, so the signature can't be moved to another volume, and a recipient can't re-encrypt the volume to someone else and keep the signature (surreptitious forwarding). The block is encrypted with ChaCha20-Poly1305 under a key derived from the file key, so only people who can open the volume see who signed it. On decryption the app shows "signed by <contact>" for a contact, "signed by unknown <fingerprint>" otherwise, and warns if a signature doesn't verify. That is the *legacy* signature (flags[4] = 1), Ed25519 only. It could be forged by a large quantum computer, which would fake a "signed by" but not read or change data. **Downgrade rule:** a legacy signature is matched to a contact by Ed25519 key only if that contact has no SLH-DSA key. For a contact who has one (they sign with both), a valid Ed25519-only signature is reported as downgraded (`SignatureStatus.DowngradedFrom`) and no name is shown, so someone who has broken Ed25519 alone cannot pass as an upgraded contact.

**Hybrid signature (flags[4] = 2, format v3.01, experimental).** Signature suite 2: Ed25519 and SLH-DSA-SHAKE-128s (FIPS 205, small variant, category 1; public key 32 bytes, signature 7,856 bytes; signing takes about 0.7 s on a Ryzen 7 9800X3D). Both signatures cover
```
"zeecrypt v3 signature suite 2" | lp(Ed25519 key, SLH-DSA key) | header MAC | SHA3-256(every chunk tag, in order)
```
The SLH-DSA signature uses the context string `zeecrypt v3 sender signature` and is randomized (hedged). The block is ChaCha20-Poly1305 (associated data `signature suite 2`, same key derivation as the legacy block) over: suite (1, = 2) | Ed25519 key (32) | Ed25519 signature (64) | SLH-DSA key (32) | SLH-DSA signature (7,856) = 7,985 bytes, plus the 16-byte tag, zero-padded to 8,032 bytes (251 units), each 32-byte unit Reed-Solomon encoded (96 bytes), 24,096 bytes on disk. A volume counts as signed only if **both** signatures verify (both are always evaluated), and a signer's name or fingerprint is reported only then. A contact is matched only when both its Ed25519 and SLH-DSA keys equal the block's; a legacy contact (Ed25519 only) therefore shows the signer as unknown. An unknown suite byte is not valid.

# Hardware Keys
A volume can require a FIDO2 security key (YubiKey, SoloKey, Google Titan, …) on top of its password. ZeeCrypt uses the key's `hmac-secret` extension (WebAuthn PRF) through the Windows WebAuthn API (`webauthn.dll`), so Windows shows its own touch and PIN prompts, and no drivers, admin rights or vendor software are needed. It needs Windows 11 22H2 or later and a key with a PIN: user verification is always required, because a key derives a different secret with and without it.

When encrypting, ZeeCrypt registers a credential on the key (one touch) and asks it for a secret from a random 32-byte salt (a second touch). The **FIDO2 stanza** (type 3) wraps the file key under
```
HKDF-SHA3-256(Argon2id(password) | keyfile key | key secret, salt = Argon2 salt, info = "zeecrypt v3 fido2 stanza")
```
Body: Argon2 salt (16) | PRF salt (32) | credential ID length (2) | credential ID | wrapped key (48). The password alone, or the key alone, opens nothing. Losing the key means losing the volume, so the app suggests also encrypting to your own public key as a backup. Security keys work with deniability (the outer layer only needs the password).

**Backup key.** A volume may carry several FIDO2 stanzas, one per key, each with its own Argon2 salt, PRF salt and credential, all wrapping the same file key. `FIDO2Password.Unwrap` tries the stanzas in order and asks the key about one credential at a time; a key that does not hold the credential (or a cancelled or timed-out prompt, which Windows reports the same way as `NotAllowedError`) moves on to the next stanza, and a key that answers with a secret that does not open its stanza fails with a wrong password. While locking, `FIDO2Password.Registered` is shared by the recipients and passed to `Register(exclude)`, which sets `pExcludeCredentialList` (WEBAUTHN_CREDENTIAL_LIST of WEBAUTHN_CREDENTIAL_EX); a key that already holds an excluded credential is refused (`InvalidStateError` becomes `ErrSameKey`). No format change: the volume stays `v3.00`.
# Counter Overflow (v2)
In the v2 format, since XChaCha20 has a max message size of 256 GiB, ZeeCrypt will use the HKDF-SHA3 mentioned above to generate a new nonce for XChaCha20 and a new IV for Serpent if the total encrypted data is more than 60 GiB. While this threshold can be increased up to 256 GiB, ZeeCrypt uses 60 GiB to prevent any edge cases with blocks or the counter used by Serpent.

# Header Format (v2)
Volumes made before v3.0.0 (header version v1.50 to v1.52) use this format; ZeeCrypt still reads it. Its header is encoded with Reed-Solomon by default since it is, after all, the most important part of the entire file. An encoded value will take up three times the size of the unencoded value.

**All offsets and sizes below are in bytes.**
| Offset | Encoded size | Decoded size | Description
| ------ | ------------ | ------------ | -----------
| 0      | 15           | 5            | Volume format version (ex. "v1.52"). Since v2.0.0 this is independent of the app version and stays "v1.52" until the format changes
| 15     | 15           | 5            | Length of comments, zero-padded to 5 bytes
| 30     | 3C           | C            | Comments with a length of C characters
| 30+3C  | 15           | 5            | Flags (paranoid mode, use keyfiles, etc.)
| 45+3C  | 48           | 16           | Salt for Argon2
| 93+3C  | 96           | 32           | Salt for HKDF-SHA3
| 189+3C | 48           | 16           | IV for Serpent
| 237+3C | 72           | 24           | Nonce for XChaCha20
| 309+3C | 192          | 64           | HMAC-SHA3-512 of the header (flags, salts, IVs), keyed by a subkey derived from the password and keyfiles
| 501+3C | 96           | 32           | SHA3-256 of keyfile key, or zeros (see "Keyfile Design")
| 597+3C | 192          | 64           | Authentication tag (BLAKE2b/HMAC-SHA3)
| 789+3C |              |              | Encrypted contents of input data

As of v1.50, this header HMAC replaces a bare SHA3-512 hash of the encryption key. Verifying it before any data is processed both detects an incorrect password and detects tampering with the header's decryption parameters (flags, salts, IVs) — closing findings PCC-001 and PCC-006 from the original Picocrypt security audit (Radically Open Security, September 2024). The comment field is deliberately excluded from this HMAC (see the in-app tooltip: comments are neither encrypted nor tamper-protected). This is a breaking format change — ZeeCrypt v1.50 cannot open volumes created by Picocrypt or by ZeeCrypt versions prior to 1.50.

As of v2.0.0, the header HMAC subkey is derived (HKDF-SHA3, info `zeecrypt-header-mac`) from the final encryption key, i.e. after the Argon2 output has been XORed with the keyfile key. In v1.50–1.51 it was derived before that XOR, so for a keyfile-only volume (empty password) the subkey depended only on `argon2id("", salt)` — computable from the header alone — and anyone could rewrite the header parameters and recompute a valid HMAC. Because the data MAC authenticates the ciphertext but not the nonce/IV, a rewritten nonce then decrypted "successfully" to garbage. This is another breaking change, but only for volumes that use keyfiles: keyfile volumes made with v1.50 or v1.51 must be decrypted with an existing copy of v1.51 before upgrading, then re-encrypted. Password-only volumes are unaffected.

# Keyfile Design
ZeeCrypt allows the use of keyfiles as an additional form of authentication. ZeeCrypt's unique "Require correct order" feature enforces the user to drop keyfiles into the window in the same order as they did when encrypting in order to decrypt the volume successfully. Here's how it works:

If correct order is not required, ZeeCrypt will take the SHA3-256 of each keyfile individually and XOR the hashes together. Finally, the result is XORed with the master key. Because the XOR operation is both commutative and associative, the order in which the keyfile hashes are XORed with each other doesn't matter - the end result is the same.

If correct order is required, ZeeCrypt will concatenate the keyfiles together in the order they were dropped into the window and take the SHA3-256 of the combined keyfiles. If the order is not correct, the keyfiles, when appended to each other, will result in a different file, and thus a different hash. So, the correct order of keyfiles is required to decrypt the volume successfully.

Because unordered keyfile hashes are XORed, two keyfiles with identical contents cancel each other out. Since v3.0.0, encryption refuses unordered keyfiles whose contents are identical (decryption still accepts them, for older volumes).

Volumes made before v3.0.0 store the SHA3-256 of the keyfile key in the header, so the app could tell "wrong keyfiles" from "wrong password". That hash lets an attacker test candidate keyfiles at SHA3 speed without the password or Argon2, so the password and keyfiles can be guessed one after the other rather than together. The v3 format has no such field: the header MAC alone verifies the keyfiles (and ZeeCrypt's v2 writer, which only tests use now, writes zeros there). On decryption of an older volume, the stored hash is still checked, so older volumes keep their more specific error messages.

Deniability requires a password since v3.0.0: the deniability layer is keyed by `argon2id(password, salt)` only, so with an empty password anyone could remove it.

# Reed-Solomon
By default, all ZeeCrypt volume headers are encoded with Reed-Solomon to improve resiliency against bit rot. The header uses N+2N encoding, where N is the size of a particular header field such as the version number, and 2N is the number of parity bytes added. Using the Berlekamp-Welch algorithm, ZeeCrypt is able to automatically detect and correct up to 2N/2=N broken bytes.

If Reed-Solomon is to be used with the input data itself, the data will be encoded using 128+8 encoding, with the data being read in 1 MiB chunks and encoded in 128-byte blocks, and the final block padded to 128 bytes using PKCS#7.

To address the edge case where the final 128-byte block happens to be padded so that it completes a full 1 MiB chunk, a flag is used to distinguish whether the last 128-byte block was padded originally or if it is just a full 128-byte block of data.

# Deniability
Plausible deniability in ZeeCrypt is achieved by simply re-encrypting the volume but without storing any identifiable header data. A new Argon2 salt and XChaCha20 nonce will be generated and stored in the deniable volume, but since both values are random, they don't reveal anything. A deniable volume will look something like this:
```
[argon2 salt][xchacha20 nonce][encrypted stream of bytes]
```

# Decrypt-Then-Verify (v2 volumes only)
Fixed in format v3, which authenticates each chunk before decrypting it (see "Volume Format v3"). For v2 volumes, ZeeCrypt computes the data's authentication tag incrementally as it decrypts each block, and only compares it against the stored tag after the entire file has been processed (this is PCC-004 from the Picocrypt security audit). A true fix requires reading the input twice — once to verify the tag before decrypting anything — which touches the Reed-Solomon repair path, the deniability temp-zip decryption wrapper, and split/recombine handling all at once, and was judged too risky to rewrite without a way to test it end-to-end.

For those volumes the impact is limited: decrypted output is always written to a `.incomplete` temp file and is only renamed to the final output path after the tag check succeeds, so tampered/attacker-controlled plaintext is never exposed to you as a finished, trusted file. The residual risk is a low-severity, side-channel-class theoretical concern (per the original audit) from decrypting attacker-controlled ciphertext into memory before the tag comparison completes. To get rid of it for an old volume, decrypt it and encrypt it again.

# Just Read the Code
The v3 format lives in `src/volume` (no UI code), the app in `src/ZeeCrypt.go`, which still contains the v2 reader. So if you need more information about how ZeeCrypt works, just read the code. It's not long, and it is well commented and will explain what happens under the hood better than a document can.
