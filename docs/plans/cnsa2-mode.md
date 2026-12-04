# CNSA 2.0 mode: plan, including the work already done

Status: **2026-12-04: the algorithm and app work is implemented (see "Result" at the end). Not implemented: LMS release signatures, outside review (the SLH-DSA release key is set in source as of 2026-12-04, but no release has embedded it yet).** Written from `CONTEXT.md`, `pq-hardening-design.md` and `pq-hardening-audit.md`. The sections below are the original plan, kept as written; where the work differed from it, "Result" says so.
The CNSA 2.0 algorithm list was first written from memory and then checked on 2026-12-04 against the NSA advisory (Sep 2022) and FAQ (Dec 2024); see section 7. A news article that prompted this plan could not be read (fetch refused), so nothing here depends on it.

## 1. What "compliant" can mean

CNSA 2.0 binds US National Security Systems. Real compliance needs validated cryptographic modules (FIPS 140-3 / CMVP), and an app cannot certify itself.

What ZeeCrypt can offer is an **algorithm-compliant mode**: when selected, every primitive is one CNSA 2.0 names, and anything else is refused. Documentation and UI must say "uses CNSA 2.0 algorithms", never "NSA-approved" or "compliant". This is the target of this plan.

## 2. Where the code stands (existing work)

| Area | Today | State |
|---|---|---|
| File cipher | XChaCha20 (+ Serpent-CTR paranoid) | released |
| Hash / MAC | SHA-3 family HMAC, BLAKE2b (v2) | released |
| Password KDF | Argon2id | released |
| Recipient KEM, suite 2 | X25519 + ML-KEM-768 hybrid | released in v3.0.0 |
| Pre-shared secret, suite 4 | suite 2 + 32-byte secret | **unreleased, uncommitted** |
| Triple hybrid, suites 5/6 | X25519 + ML-KEM-1024 + FrodoKEM-640 (+ secret) | **unreleased, uncommitted** |
| Sender signature | Ed25519 (v3.0.0); Ed25519 + SLH-DSA-SHAKE-128s hybrid (flags[4]=2) unreleased | mixed |
| Release signature | Ed25519 (v1); Ed25519 + SLH-DSA-SHAKE-192s (v2) unreleased | `releaseSLHDSAKey` empty |
| Identity file | format 1; format 2 when upgraded or a contact has a secret | unreleased for format 2 |
| Re-wrap | `volume/rewrap.go`, signature dropped | unreleased |

All of the unreleased work is **experimental, with no outside review** (design doc, "Before this is called anything but experimental").

Known gaps carried from the audit that this plan touches: G2 (unknown stanza types silently skipped), G4 (no per-stanza size cap), G7 (`releasePublicKey` empty in source; CI injection not confirmed), G8 (signed volumes lose the signature on re-wrap). Design decision 1 also records that FrodoKEM-640 misses the category 3 target.

## 3. Gap against CNSA 2.0

| CNSA 2.0 item | ZeeCrypt | Gap |
|---|---|---|
| AES-256 | XChaCha20 | Add AES-256 suite |
| SHA-384 / SHA-512 | SHA3-256, BLAKE2b | Add SHA-2 based KDF/MAC path |
| ML-KEM-1024 (key establishment) | suite 2 uses -768; suites 5/6 use -1024 but hybrid with FrodoKEM | Add a suite using ML-KEM-1024 as specified |
| ML-DSA-87 (general signatures) | Ed25519, SLH-DSA | Add ML-DSA-87 sender signatures |
| LMS / XMSS (software and firmware signing) | Ed25519 + SLH-DSA | Add LMS release signatures |
| Password hashing | Argon2id (not in the list) | Strict mode needs an approved PBKDF (PBKDF2-HMAC-SHA-384/512) |
| Hybrid vs pure | hybrids everywhere | Unconfirmed whether NSA accepts hybrids. Provide a pure suite and treat hybrid status as a Step 0 question. |

Not covered by CNSA 2.0 and out of scope: Reed-Solomon, deniability wrapping, split files, the UI.

## 4. Plan

Do the phases in order. Each ends with `go test ./...` green and the compatibility corpora (`keys/testdata/v3.0.0`, v1.51 fixtures) still opening. **Never regenerate `keys/testdata/v3.0.0`.**

### Phase A: land what exists (prerequisite, no new design)

1. Commit the post-quantum work on its own branch. Current tree shows only `.gitignore`, `.opencode/` and `AGENTS.md` as changed, so confirm where the implementation actually lives before assuming it is uncommitted (CONTEXT.md says uncommitted; `git status` at session start shows otherwise). Reconcile this first.
2. Arrange the outside review named in the design doc: `volume/suites.go` (combiner), `volume/signature.go` (hybrid block), the identity file format 2.
3. Close G2 (report unknown stanza types when no stanza opens), G4 (per-type stanza size cap), G7 (verify CI injects `releasePublicKey`; fail the release build if empty).
4. Generate the SLH-DSA release key offline, set `releaseSLHDSAKey`, ship as a release (v4.2.0). The first release embedding that key is trusted through Ed25519 alone, as the design notes.
5. Manual per-release check: FIDO2 with a real YubiKey (the `fido2` tests only check struct layouts).

Exit: a released, reviewed v3.01 format. CNSA work starts from a stable base.

### Phase B: Step 0, pin the requirements

1. Read the NSA CNSA 2.0 FAQ and CNSSP 15 directly. Record in this file: exact algorithm list and parameter sets, whether hybrids are allowed, whether ML-DSA-87 and LMS are both required for the roles above, current dates, and what applies to a commercial file-encryption tool.
2. Decide the claim wording for the README ("uses CNSA 2.0 algorithms").
3. Decide whether FIPS-validated crypto matters to the owner. If yes, the Go standard library FIPS 140-3 module (GOFIPS140) is the realistic route for AES, SHA-2 and HMAC; CIRCL's ML-KEM and ML-DSA are not validated. Record the limit, do not paper over it.

### Phase C: format design

New suite family, **format `v3.02`** (v3.0.0 and v3.01 readers refuse it cleanly, as v3.00 readers refuse v3.01). Volumes using only older features keep their old version marker.

- **Header flag/suite**: a volume-level "CNSA 2.0 mode" marker under the header MAC, so a reader can refuse mixed volumes (any non-CNSA stanza or cipher in a CNSA volume is an error, not a skip).
- **Cipher ID**: add a cipher field (today the cipher is implied). AES-256-GCM per chunk is the simplest fit for the existing chunk MAC + index + last-bit scheme; confirm nonce construction per chunk cannot repeat (derive from chunk index plus a per-volume random prefix) and cap the volume size accordingly.
- **KDF/MAC**: HKDF-SHA-384 (or -512) and HMAC-SHA-384 for subkeys, header MAC and chunk MACs in this mode.
- **Stanza types** (reserved range 7 to 15): suggested 7 = pure ML-KEM-1024 recipient, 8 = same + pre-shared secret, 9 = password with PBKDF2 (see below). Each gets its own HKDF info label naming all components and the same hash-everything combiner as `suiteWrapKey`.
- **Signatures**: new flags[4] value for ML-DSA-87 (4.6 KB signature, 2.6 KB public key); the signature block is already variable after the hybrid work.
- Update `Internals.md` first, then code.

### Phase D: implementation (in this order, each with tests)

1. AES-256 chunk path and cipher ID, including Reed-Solomon, paranoid and deniability interactions (decide whether paranoid, which cascades Serpent, is allowed in CNSA mode: probably not).
2. SHA-2 KDF/MAC path.
3. ML-KEM-1024 pure recipient suite, upgraded identity gets the extra key (identity format 3 or an extension of 2; keep the "needs a newer ZeeCrypt" path), new `zeecryptpq` public key variant or file.
4. ML-DSA-87 sender signatures, with the same rule: name shown only if verification passes.
5. PBKDF2-HMAC-SHA-512 password stanza. **Weaker against GPU cracking than Argon2id**: opt-in, with a minimum iteration count and a UI warning, and enforce a long password in this mode.
6. LMS release signing in `internal/releasesig` and `cmd/zeecrypt-sign` (v3 release signature). LMS is **stateful**: reusing a one-time key forfeits security. Design key custody (offline, a monotonic counter file, refuse to sign if the counter is not advanced) before writing code. Check library maturity; if no Go library is maintained enough, treat it as a separate decision rather than writing our own.
7. Re-wrap for the new suites; keep the rule that a re-wrap drops the signature (G8), or add a signer-required option.
8. Mode switch in the UI and CLI: a "CNSA 2.0 mode" option that restricts choices, refuses FIDO2 (its hmac-secret is SHA-256 based) unless Step 0 says otherwise, and refuses incompatible options with a plain message.

### Phase E: testing and docs

- Round trips for every new suite, with Reed-Solomon, one and many recipients, mixed legacy/upgraded contacts.
- Negative tests mirroring `TestNewSuiteStanzaTampering`: relabelled types, swapped ciphertexts, wrong cipher ID, mixed-mode volumes, truncated chunks.
- Forward rejection: assert v3.0.0 and v3.01 behaviour on a `v3.02` header.
- Known-answer tests from NIST/ACVP vectors for AES-GCM, ML-KEM-1024, ML-DSA-87 and LMS where the libraries ship them.
- Fuzz the new parsers (`FuzzReadHeader` and friends).
- Update `README.md`, `Internals.md`, `Changelog.md`, `CONTEXT.md`. Run tests at low priority: `GOMAXPROCS=2 go test -p 1 ./...`.

### Phase F: review and release

Outside review of the combiner, cipher construction and LMS state handling before the release is described as anything but experimental. Release as a minor version. Keep claim wording from Phase B.

## 5. Risks and open questions

- **Scope**: Phase D roughly matches the whole post-quantum effort. Phase A should not be skipped to save time.
- **Hybrid status** (Phase B): if NSA rejects hybrids, suites 2 and 4 to 6 stay for general use but cannot be used in CNSA mode, which is why a pure suite is planned.
- **Validated modules**: algorithm-compliant is not module-validated. Be explicit in docs.
- **LMS**: statefulness and library maturity are the largest technical risk.
- **PBKDF2**: the approved KDF is a security downgrade for passwords; do not make it the default.
- **Library trust**: CIRCL and the Picocrypt forks are pinned. Any new dependency needs the same checksum and review as the others.
- **Out of scope**: side channels, key storage hardening, FrodoKEM replacement (design decision 1 remains open).

## 6. Result (2026-12-04)

### Corrections to section 2
- The post-quantum work was **already committed and released** (v3.1.0, v4.0.0; commit `5b49847`), not uncommitted: `CONTEXT.md` was stale and has been fixed. Phase A step 1 was therefore moot.
- Audit findings G2 (unknown stanza types), G4 (per-stanza size cap) and G5 (identity file version) were already fixed in v3.1.0 (see `Changelog.md`). `releasePublicKey` (Ed25519) is set in source. G7's remaining half is the SLH-DSA key: `releaseSLHDSAKey` is **still empty**.

### Done
| Item | Where |
|---|---|
| Format `v3.02`, mode implied by the version label | `volume/volume.go`, `volume/cnsa.go` |
| AES-256-CTR data, HMAC-SHA-384 tags and header MAC, HKDF-SHA-384, AES-GCM wrapping | `volume/cnsa.go` |
| Stanza 7 (pure ML-KEM-1024), 8 (+ PSK), 9 (PBKDF2-HMAC-SHA-512, 600k to 50M iterations accepted, 3M used) | `volume/cnsa.go` |
| ML-DSA-87 sender signatures (CIRCL `mldsa87`) | `volume/signature.go` |
| Mixed modes refused on write, read and re-wrap; Serpent refused | `volume.go`, `rewrap.go` |
| Identity file format 3, CNSA keys, `zeecryptcnsa1…` key files, CNSA contacts with shared secrets | `keys/cnsa.go`, `keys/keys.go` |
| "Government (CNSA 2.0)" strength card, summary rows, refusals, CNSA keys card | `ui.go`, `cnsaui.go`, `keysdialog.go` |
| ML-DSA known-answer tests added to both CI workflows | `.github/workflows/*.yml` |
| Spec in `Internals.md`, user text in `README.md`, `Changelog.md`, `CONTEXT.md` | |

### Tests
`volume/cnsa_test.go` (round trips with and without Reed-Solomon at chunk boundaries, an **independent re-implementation of the documented construction with the standard library** checking the header MAC, chunk tag and data, wrong keys, mode mixing, tampering across the whole file, repair, signatures and their forgery cases, PBKDF2 bounds, stanza tampering, re-wrap), `keys/cnsa_test.go` (key encoding, fingerprints, identity file, junk input, contacts, end-to-end sign and open) and `cnsaui_test.go` (through `work()`: password and key volumes, refusals). The existing `volume`, `keys` and the touched app tests still pass. The full app suite (1 GiB Argon2 runs) was not run in full, to keep CPU use low; run `GOMAXPROCS=2 go test -p 1 ./...` before a release.

Bugs the tests caught while writing this: re-wrap accepted recipients of the other mode and wrote a mixed header (fixed, `rewrap.go`).

### Not done, and why
- **LMS/XMSS release signatures.** No maintained Go library is available offline in the module cache or in CIRCL, and a hand-written one would be a bigger risk than the choice of algorithm. Needs a decision (a vetted library, or accept that release signatures stay Ed25519 + SLH-DSA). Its statefulness needs a key-custody design first.
- **SLH-DSA release key** (`releaseSLHDSAKey`): generated offline by the owner and set in `src/ZeeCrypt.go` on 2026-12-04 (public key only; the private key never came here). Still to do: the transition release that embeds it must be signed with Ed25519 only, then later releases are signed locally with both keys (`src/README.md`).
- **Outside review**, which was declined for this work. The design has had only its own tests.
- **Checking the algorithm list against the NSA's documents**: done 2026-12-04, see section 7. KDF, MAC and mode choices are not addressed by those documents.
- **FIPS 140-3 validated modules** (Phase B step 3): not attempted. Go's FIPS 140-3 mode could cover AES, SHA-2 and HMAC, but CIRCL's ML-KEM/ML-DSA are not validated, and ML-KEM here is `crypto/mlkem`. Decide before making any claim about validation.
- **FIDO2 in CNSA mode**: refused, not ported.
- **Version bump and release**: `VERSION`, `winres.json` and `var version` are untouched; the changelog entry is "Unreleased".
- **The keys dialog layout** (CNSA card under More, and the changed "Who can open it" card in CNSA mode) was built and its code path compiles, but I could not view it: screen capture stopped working during the check. The strength card and summary box were viewed and render correctly.

## 7. Check against the NSA documents (2026-12-04)

Read from files kept in `docs/reference/`: `CSA_CNSA_2.0_ALGORITHMS.PDF` (advisory, PP-22-1338, **Sep 2022 Ver. 1.0**) and `CSI_CNSA_2.0_FAQ_.pdf` (FAQ, PP-24-4014, **Dec 2024 Ver. 2.1**). The NSA site lists a newer FAQ folder ("09-2026"); the copy read is Dec 2024, so re-check against any newer one. The advisory predates FIPS 203/204 (it says Kyber/Dilithium, "TBD"); the FAQ says only ML-KEM and ML-DSA per FIPS 203/204 count.

**Confirmed**
- AES: "Use 256-bit keys". No mode is named, so AES-256-CTR is not excluded. (A search summary had said AES-GCM only; that came from a CSfC draft, not these documents.)
- SHA-384 or SHA-512 for all levels. SHA-384 is what this mode uses.
- ML-KEM-1024 and ML-DSA-87.
- SHA-3 and SHAKE are **not** approved as a general hash outside algorithms that prescribe them. The CNSA path uses none (SHA-384/512 only; `volume/cnsa.go`, `signCNSA`). The SHA3-256 and SLH-DSA code is only on the standard path.
- HashML-DSA (pre-hash) is **not allowed**. `signCNSA` uses pure ML-DSA (`mldsa87.SignTo` with a context string, `Verify`), not the pre-hash variant.
- Hybrids: NSA does not require them and does not recommend them. A hybrid that adds a symmetric pre-shared key under established standards (RFC 8773, 8784) "may be appropriate". Stanza 8 (ML-KEM-1024 + shared secret) is that shape. There is no classical-plus-ML-KEM hybrid in this mode, which fits.
- LMS/XMSS apply to software and firmware signing only. NSA also says validated ML-DSA "is approved for all signing use cases". LMS/XMSS must follow SP 800-208, including state management and signing in hardware. So skipping LMS for release signatures is not a gap against file encryption, and a software-only LMS signer would not meet the standard anyway. HSS and XMSS^MT are not allowed.

**Not covered by the documents (so unverified)**
- HMAC-SHA-384, HKDF-SHA-384 and PBKDF2-HMAC-SHA-512 are not mentioned. They are built on SHA-2 and are the usual choices, but the documents do not approve or reject them. AES-GCM key wrapping and AES-CTR are likewise not named. Treat the key-derivation and MAC choices as unconfirmed.
- Nothing on password-based encryption or file formats.

**Validation (corrects an earlier line in this plan)**
- The advisory says NSS should **not** be assessed against "FIPS-validated". Products must be NSA-approved, generally NIAP-validated against an approved protection profile (CNSSP 11), configured per CNSSP 15. The FAQ also expects CAVP/CMVP-validated implementations for LMS/XMSS. So "FIPS 140-3 module" is not the route; NIAP validation is. This tool has none. It stays algorithm-aligned only.

**Dates stated:** software/firmware signing exclusive CNSA 2.0 by 2030; web and cloud by 2033; networking by 2030; operating systems by 2033; everything done by 2035.
