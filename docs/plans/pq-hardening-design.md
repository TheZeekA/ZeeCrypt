# Post-quantum hardening: design and decisions

Status: implemented locally, uncommitted, 2026-12-01. **Experimental: no outside review yet.**
Companion to `pq-hardening-audit.md` (what the code did before) and the plan this implements (Phases 0 to 5). Byte-level formats are in `Internals.md`.

The owner delegated every open decision. Each was taken on best practice and is recorded here so it can be revisited.

## Decisions

| # | Question | Decision | Reason |
|---|---|---|---|
| 1 | Third KEM | **FrodoKEM-640-SHAKE** from CIRCL v1.6.5 | The only candidate in a widely used, maintained Go library. FrodoKEM-976/1344 exist only in dormant third-party code (go-frodokem: last commit 2021, round-3 KATs only); Classic McEliece and HQC only in small, pre-standard, or forked packages. A weaker-but-maintained library beats a stronger-but-unmaintained one for security code. The plan asked for category 3 or 5: **not met; documented**. The goal (an attacker must break three unrelated assumptions) holds, since the combiner needs every component. A stronger KEM becomes a new suite ID, with no format change. |
| 2 | Triple-hybrid default for upgraded contacts | **Yes, automatic** | There is no negotiation: the sender uses the strongest suite the recipient's key supports. It is only used for people who upgraded, who asked for it. Legacy contacts keep the v3.0.0 suite. |
| 3 | SLH-DSA parameters | **Releases: SHAKE-192s. Sender signatures: SHAKE-128s.** | "s" variants for small signatures (releases are signed a few times a year; sender signatures sit in every signed volume). Releases get category 3 since a forged update is the worst case and the 16 KB signature is downloaded once. Sender signatures use category 1: 7.9 KB, 0.7 s to sign on a Ryzen 7 9800X3D (`BenchmarkHybridSign`). SHAKE rather than SHA-2 so the construction matches the rest of ZeeCrypt (SHA-3 family). |
| 4 | Does the header reveal that an entry needs a shared secret? | **Yes** (distinct stanza types 4 and 6) | Suite IDs must be explicit and bound, and a type ID is the suite ID everywhere else. Cost: a header reader learns that a recipient entry uses a shared secret, not who it is for or what the secret is. Hiding it would mean one type with a hidden flag inside the encrypted-looking body, which is harder to reason about and gains little: a recipient's stanza already reveals the suite. A wrong secret still gives the generic error. |
| 5 | Extension of v3 or a v4 format? | **Extension: format version `v3.01`** | The reader already accepts exactly `v3.00` and refuses any other `v3.NN` with "needs a newer ZeeCrypt" before reading further. Volumes that only use v3.0.0 features stay `v3.00`, so v3.0.0 keeps opening them. A v4 would add a second parser for nothing. |
| 6 | Where do release keys live? | **Ed25519 as today (CI secret or offline); SLH-DSA offline only.** | The plan says the SLH-DSA key should stay out of CI if releases can be signed locally. `zeecrypt-sign` signs locally with both; when `releaseSLHDSAKey` is set, the workflow builds a **draft** release and the owner signs and uploads the `.sig` files. See `src/README.md`. |

Other choices:
- **Suite IDs = stanza types** (4, 5, 6), no separate field, so there is one source of truth. Types 7 to 15 are reserved.
- **Pre-shared secrets** are always generated (32 random bytes). Typed passphrases are not offered.
- **Fingerprints** now cover every component key (128 bits), fixing audit finding G1.
- **Password generator**: unchanged. Its default is already 32 characters (the plan's threshold is about 20). UI text for long-lived secrets is in the README.
- **Re-wrap** reuses the HKDF salt and the file key, so data chunks are copied unchanged; the signature is dropped because it covers the header MAC.
- **G3** (wrong key / tampered header / tampered data give different messages) is left as is for password volumes and recorded in the audit: collapsing them would remove useful diagnostics for the common case. For the new suites, every wrong key, wrong shared secret or modified stanza produces the same `ErrIncorrect` ("no key opened the volume").

## What changed, per phase

0. **Audit** (`pq-hardening-audit.md`).
1. **Pre-shared secret**: stanza types 4 and 6, per-contact secret in the identity file (`contact2:` lines), generate / import / export / remove in the contacts dialog, "+secret" shown on the contact, used automatically when encrypting and tried automatically when opening.
2. **Release signing**: `releasesig` v2 format with SLH-DSA-SHAKE-192s, `releaseSLHDSAKey` in the app, `zeecrypt-sign keygen-slhdsa` / hybrid `sign` / `verify`, workflow draft-release path.
3. **Triple hybrid**: stanza type 5 (and 6), `PQRecipient`, upgraded identities (format 2) and `zeecryptpq1…` public keys (shared as files), contact upgrade in place, fingerprints over all components.
4. **Hybrid sender signatures**: flags[4] = 2, 24 KB signature block, both signatures required, name shown only if both verify, legacy signatures still verify and are labelled.
5. **Re-wrap, guidance, docs**.

## Threat notes

- A downgrade needs the attacker to remove a suite entry the sender chose. The sender picks one suite per recipient and there is no negotiation. A forged weaker entry doesn't help: it would have to wrap the file key, which needs the recipient's public key and gives the attacker nothing they didn't have to start with. The version, every stanza and every suite ID are under the header MAC, which a recipient checks after opening a stanza.
- A relabelled stanza (suite 6 as 5, etc.) fails: the type is in the salt, the info string and the AEAD associated data (`TestNewSuiteStanzaTampering`).
- An attacker who can supply a contact's "upgraded" key (same legacy parts, their own extra keys) gains nothing for decryption, since suites 5/6 still need the victim's X25519 private key, nor for signatures, since both Ed25519 and SLH-DSA must verify. Adding it is still a trust decision, so the UI shows the new fingerprint when it upgrades a contact.
- The first release embedding the SLH-DSA key is trusted through Ed25519 alone. Unavoidable, hence shipping it while Ed25519 is safe.
- Not addressed (out of scope in the plan): side channels, FIDO2 changes, ML-DSA, changing existing volume types.

## Testing

All under `go test ./...` (heavy tests are skipped with `-short`):
- Round trips for every suite, with and without Reed-Solomon / paranoid, one and many recipients, legacy and upgraded mixed (`volume/pq_test.go`, `keys/pq_test.go`, `pskui_test.go`).
- Negative: flipped bytes in every stanza field, relabelled suites, swapped ciphertexts, mixed key components, wrong / missing / extra shared secrets, damaged and forged signature blocks (each half replaced or removed), a signature moved to another recipient, unknown stanza types, `v3.00` claiming a hybrid flag.
- Compatibility corpus from v3.0.0 (`keys/testdata/v3.0.0`, never regenerated) opens on every run, alongside the existing v1.51 corpus. Forward rejection is checked by asserting the version string v3.0.0 branches on.
- Combiner and primitive pins (regression, not independent vectors). Official vectors: `go test github.com/cloudflare/circl/kem/frodo/... github.com/cloudflare/circl/sign/slhdsa` runs CIRCL's own KAT / ACVP tests (done once for this work, see the audit).
- Fuzzing: `FuzzReadHeader`, `FuzzParseBlock`, `FuzzParsePublicKey`, `FuzzUnmarshalIdentity`.
- Performance and size: see the audit's "Measurements" section.

## Before this is called anything but experimental

Outside review of this note, the combiner (`volume/suites.go`) and the hybrid signature block (`volume/signature.go`).
