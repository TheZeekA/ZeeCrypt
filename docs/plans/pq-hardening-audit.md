# Post-quantum hardening: Phase 0 audit

Status: written 2026-12-01 as the read-only Phase 0 audit; the "Resolution" and "Measurements" sections at the end record what was done afterwards. The text above describes the code as it was at commit 34410b4.
Basis: `Internals.md`, `src/volume/*`, `src/keys/keys.go`, `src/internal/releasesig`, the updater in `src/ZeeCrypt.go`, `src/v3work.go`, `docs/plans/v3-feature-plan.md`. Line references are to the tree at commit 34410b4.

## Answers

**1. Algorithm ID per recipient entry?** Only the one-byte stanza *type* (1 password, 2 recipient, 3 FIDO2). Type 2 means "X25519 + ML-KEM-768" and nothing else; the algorithms are implied by type plus the exact body length (1168 bytes), which `HybridIdentity.Unwrap` enforces. The type byte is covered by the header MAC (`encodeBlock`) and is the AEAD associated data of the wrapped key (`seal`), so a stanza cannot be relabelled. It is not an input to the wrap-key HKDF; the info string is a constant. In practice type = suite ID today, which is workable for new suites (see registry).

**2. File key wrapped per recipient, or derived from the exchange?** A random 32-byte file key (`randBytes(32)` in `Encrypt`) wrapped separately in each stanza. **Phase 5 re-wrap is possible.** Caveat: the sender signature covers the header MAC, which covers every stanza (`signedMessage`), so a re-wrapped volume invalidates an existing signature. Re-wrap must either drop the signature (and say so) or require the signer.

**3. Authenticated header bytes.** HMAC-SHA3-256, key HKDF(fileKey, hkdfSalt, "zeecrypt v3 header"), over: version string, comments (length-prefixed), the 5 flag bytes, and the header block without its MAC (HKDF salt, stanza count, every stanza's type, length and body). Not covered: Reed-Solomon parity (by design), the signature block (it has its own AEAD, bound to the file key), the data chunks (each has its own MAC; the signature ties them to the header). The MAC is checked only after a stanza opens, so only recipients can detect header tampering.

**4. Combiner today.** `HKDF-SHA3-256(ikm = xShared || mlkemShared, salt = SHA3-256(ephemeralX || mlkemCiphertext || recipientX25519 || recipientMLKEM), info = "zeecrypt v3 recipient stanza")`. This hashes both secrets, both ciphertexts-equivalents (ephemeral key, KEM ciphertext) and both recipient public keys, all fixed length, with a domain label and no XOR. It meets the ground rule except that the suite ID is only implicit in the label. New suites must use their own label that names the full suite and must include every component.

**5. Identity file versioning.** None. It is a plaintext list inside a v3 volume: comment lines, exactly one `ZEECRYPT-SECRET-KEY-1…` line whose decoded length must equal `secretKeySize` (X25519 32 + Ed25519 seed 32 + ML-KEM seed 64), and `contact:` lines. Any unknown non-comment line makes `unmarshal` fail with "the identity file is damaged". So new key types can be added as new line kinds without breaking the old secret line, but an old build would report a misleading "damaged" error. Needs a version line and a clear "needs a newer ZeeCrypt" path before adding keys. Loading is capped at 4 MiB (`limitedWriter`), enough for a McEliece key pair only if the cap is revisited.

**6. Public key encoding.** Bech32 with HRP `zeecrypt`, payload X25519 (32) | Ed25519 (32) | ML-KEM-768 encapsulation key (1184), fixed layout checked by exact length. No type or version prefix beyond the HRP, so a different key layout would need a new HRP or a version byte. Bech32's usual length limit and checksum strength for payloads of 15 KB or more is unverified; I did not read `bech32.go` for this. Large keys will be files anyway, as the plan says.

**7. Fingerprint.** First 80 bits of SHA-256 of the **Ed25519 public key only** (`volume.Fingerprint`). It does not cover the X25519 or ML-KEM keys. Someone who substitutes the encryption half of a public key while keeping the Ed25519 half produces the same fingerprint, so comparing fingerprints out of band does not authenticate the keys data is encrypted to. This is an existing gap, independent of the plan. See finding G1.

**8. Signature.** In a fixed 128-byte (384 on disk) block right after the header block, present when `flags[4]` is 1. It holds ChaCha20-Poly1305 sealed (Ed25519 public key 32 | signature 64) under HKDF(header key, "zeecrypt v3 signature block"). Signed message: `"zeecrypt v3 signature" | header MAC | SHA3-256(all chunk tags)`. The algorithm is not identified; it is Ed25519 because the block is that size. A hybrid signature needs a bigger or variable block, which `sigBlockEncodedSize`, `sigBlockOffset` and `ReadHeader` hard-code, and a new way to signal it, since flags must be 0 or 1 (`ReadHeader` rejects anything else as damaged). Signature failure surfaces as `Valid == false` with the key still named in `SignatureStatus.Key`; Phase 4 must stop showing a name on failure.

**9. Updater.** `checkForUpdates` reads the GitHub latest-release API, takes assets `ZeeCrypt.exe` and `ZeeCrypt.exe.sig`, and the SHA-256 from the release body. `applyUpdate` downloads, compares SHA-256 with the body's value, then (only if `releasePublicKey != ""`) downloads the `.sig` (4096-byte limit) and runs `releasesig.Verify`: Ed25519 over `zeecrypt-release-signature-v1 / file / version / sha256`. The version comes from the release tag, and `isNewerVersion` rejects non-newer tags before download. The release public key is a package variable in `src/ZeeCrypt.go:118`. **In source it is the empty string, which disables signature enforcement.** I did not check whether CI injects it at build time (`build-windows.yml`), so whether shipped binaries enforce signatures is unconfirmed. Only `ZeeCrypt.exe` is signed; the MSI is not verified by the app.

**10. Reed-Solomon, splitting, deniability.** Every header field is RS-encoded per fixed unit (5->15, 32->96, 1->3 for comments); parity is not authenticated, and the MAC is computed over decoded data. The header block is limited to 16 MiB (`maxBlockSize`) and 4096 stanzas, with no per-stanza cap. RS triples the header: a 20 KB stanza costs 60 KB, and a 1 MB stanza costs 3 MB per recipient. Deniability wraps the whole finished volume, so the header is invisible and stanzas are irrelevant; it is refused with public keys. Splitting happens in `work()` after the core and recombination before it, so the header sits in the first chunk file. Whether a header larger than the user's chosen split size works was not tested here.

## Gap list

- **G1 (existing, medium).** Fingerprint covers only Ed25519 (Q7). Fix in the Phase 3 identity change: hash every component key under a labelled, length-prefixed encoding.
- **G2 (existing, low).** Unknown stanza types, and type-2 stanzas of the wrong length, are skipped silently (`continue` in `Unwrap`). A volume whose only usable stanza is a future type reports "no key opened the volume" rather than "needs a newer ZeeCrypt", contrary to the fail-closed rule. Fix: `unlock` should report unknown types when no stanza opens.
- **G3 (existing, low).** Wrong key (`ErrIncorrect`), header tamper (`ErrHeaderModified`) and chunk tamper (`ErrDamaged`) are distinct errors. The ground rule asks for one generic error for wrong key, wrong shared secret and tampered data. Decide whether the UI collapses them for public-key volumes.
- **G4.** No per-stanza size cap in `parseBlock`; add one per type before accepting 15 KB to 1 MB entries.
- **G5.** Identity file has no version line (Q5).
- **G6.** Signature block is fixed-size and unidentified; flags are strictly 0/1 (Q8).
- **G7.** `releasePublicKey` is empty in source (Q9). Confirm CI injection before Phase 2 relies on it.
- **G8.** Signed volumes cannot be re-wrapped without losing the signature (Q2).
- **G9.** Public key has no type prefix (Q6).
- **G10.** Library availability for the third KEM and SLH-DSA is **not verified** (below).

## Forward-compatibility finding for the v3-or-v4 decision

`ReadHeader` accepts any `v3.NN`, and returns "volume format vX needs a newer ZeeCrypt" for any version other than exactly `v3.00`, before writing anything. v3.0.0 will therefore cleanly refuse a `v3.01` volume. A bump to `v3.01` for volumes that use new suites gives the "forward rejection" acceptance check for free, without a v4 format. Volumes that use only old suites could stay `v3.00` and remain readable by v3.0.0. This is a proposal for decision 5, not a settled design.

## Proposed suite registry

Stanza type byte, kept as the suite ID (decision: no separate field, to avoid a second source of truth).

| ID | Suite | Phase | Status |
|---|---|---|---|
| 1 | Password (+ keyfiles) | existing | |
| 2 | X25519 + ML-KEM-768 | existing | |
| 3 | FIDO2 + password | existing | |
| 4 | X25519 + ML-KEM-768 + pre-shared secret | 1 | proposed |
| 5 | X25519 + ML-KEM-1024 + third KEM | 3 | third KEM pending decision 1 |
| 6 | Suite 5 + pre-shared secret | 3 | proposed, defined now as the plan requires |
| 7-15 | reserved | | |

Each new suite gets its own HKDF info label naming all components, e.g. `"zeecrypt v3 suite 5: x25519+mlkem1024+<kem>"`, and a combiner that hashes all secrets, ciphertexts and public keys as in answer 4. The pre-shared secret enters as an additional fixed-length secret.

Signature suites: 1 = Ed25519 (existing, implicit, 128-byte block); 2 = Ed25519 + SLH-DSA (Phase 4, variable-length block, signalled by a new header version or flag; see the v3.01 note). Release signatures: file header `zeecrypt-release-signature-v1` is Ed25519 only; Phase 2 adds `...-v2` carrying both.

## Library availability (not confirmed)

- Confirmed from the repo: `go.mod` is Go 1.24.2 with `golang.org/x/crypto v0.40.0` and no CIRCL. `crypto/mlkem` is used from the standard library; its 1024 variant is expected in the same package but I did not compile against it.
- Not confirmed: whether a maintained Go implementation exists at level 3 or 5 for FrodoKEM, Classic McEliece or HQC, and whether SLH-DSA (and which parameter sets) is available in CIRCL or a newer standard library. Go was not on PATH in this environment and CIRCL is not in the local module cache, so I could not run `go doc` or `go list`. Two web searches were inconclusive: one third-party project lists these algorithms but does not say which backend provides them. Per the plan, the next step is to check the CIRCL repository and pkg.go.dev directly, then report before Phase 3 design. Nothing has been substituted.

## Gate

Owner review needed on: G1 to G3 as separate findings; the v3.01 proposal; the registry; and then the library check result.

---

## Resolution (2026-12-01, local, uncommitted)

The owner delegated the open decisions; see `pq-hardening-design.md`.

| Finding | Outcome |
|---|---|
| G1 fingerprint covers only Ed25519 | Fixed: 128-bit fingerprint over every component key; signers get a separate signing fingerprint. |
| G2 unknown stanza types skipped silently | Fixed: `ErrNeedsNewer` when nothing opens and a stanza type is unknown. |
| G3 distinct wrong-key / tamper errors | Left for password volumes (useful diagnostics). New suites: every wrong key, wrong shared secret or modified stanza gives the same `ErrIncorrect`. |
| G4 no per-stanza size cap | Fixed: 1 MiB per stanza at parse time; public keys 128 KiB of text; identity files 32 MiB; `.sig` files 64 KiB. |
| G5 identity file unversioned | Fixed: `# format:` line; format 1 stays v3.0.0-compatible, newer formats are refused with a clear message. |
| G6 signature block fixed and unidentified | Fixed: flags[4] = 2 with a suite byte inside the block (version v3.01 only). |
| G7 `releasePublicKey` empty in source | **Still open for the owner.** CI reads the key from the source (`^var releasePublicKey = "…"`) and skips signing when it is empty, so releases are currently unsigned and the updater checks SHA-256 only. Set it (and the SLH-DSA key later) as described in `src/README.md`. |
| G8 re-wrap drops signatures | Documented and reported to the user (`SignatureDropped`). |
| G9 public key has no type prefix | Upgraded keys use HRP `zeecryptpq` with a version byte; the legacy key is unchanged. |
| G10 library availability | Checked. Present in CIRCL v1.6.5: FrodoKEM-640-SHAKE only (category 1), SLH-DSA all parameter sets. Not present in CIRCL: FrodoKEM-976/1344, Classic McEliece, HQC. Third-party packages exist (go-frodokem: 976/1344 but last commit 2021, round-3 vectors; go-hqc: pre-FIPS; McEliece forks) and were not adopted. Go 1.27.4 stdlib has `crypto/mldsa` (not used: ML-DSA is out of scope). Decision: FrodoKEM-640-SHAKE. |

Q1 and Q4 note: type 2 remains implicit-suite exactly as v3.0.0 wrote it; types 4 to 6 bind the suite ID in salt, info and associated data.

## Measurements

Machine: Ryzen 7 9800X3D, tests at idle priority with `GOMAXPROCS=2`.

- Hybrid signature (Ed25519 + SLH-DSA-SHAKE-128s): about 0.70 s to sign, verification is fast (`BenchmarkHybridSign`). Legacy Ed25519 signing is microseconds, so this is the added cost of signing with an upgraded identity.
- Suite 5 wrap + unwrap: about 6.9 ms per recipient (`BenchmarkSuite5Wrap`), on top of one Argon2id run for password volumes. Nothing else adds more than a second to a typical operation.
- Header growth: a suite 5 stanza body is 11,368 bytes, about 34 KB after Reed-Solomon, per recipient; a hybrid signature block is 24,096 bytes on disk. `TestLargeHeaderSplitAndRepair` checks a two-recipient signed volume split into 2 KiB chunks (header spanning dozens of chunks) with header and data damage repaired.
- Unpacked executable (`-s -w`, static, GOAMD64=v1, no UPX locally): 14,374,912 bytes before, 14,647,808 after (+272,896, +1.9%). The README's 4.5 MiB is the UPX-packed release; the packed size was not measured here, expect roughly +0.1 MiB. Check it when CI builds.
- Fuzzing, 15 to 20 s each: `FuzzParseBlock` (1.1 M executions), `FuzzParsePublicKey`, `FuzzUnmarshalIdentity` (1.4 M): no crashes. `FuzzReadHeader` ran only 8 executions in 20 s on its seeds (the harness is slow, not the parser: `ReadHeader` on random data returns immediately); run it longer in CI or locally.
- Official vectors: `go test -short github.com/cloudflare/circl/kem/frodo/... github.com/cloudflare/circl/sign/slhdsa` passes (FrodoKEM KATs; SLH-DSA ACVP). ML-KEM-1024 and X25519 are Go standard library, covered by Go's own vectors.
- `govulncheck` found one reachable vulnerability that predates this work: GO-2026-6865 in `klauspost/compress` v1.18.0 (panic on two-block frames, reachable through decryption's zstd path). Fixed by upgrading to v1.20.2; the scan now reports none reachable.
