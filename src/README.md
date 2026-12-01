# Running From Source
If you would like to run ZeeCrypt from source, you've come to the right place. Running from source is very simple. ZeeCrypt can easily be compiled from source with only a Go and C compiler. All you need is ten minutes and an Internet connection.

# 1. Prerequisites
**Windows:** A C compiler, ideally TDM-GCC or MinGW-w64

# 2. Install Go
If you don't have Go installed, download it from <a href="https://go.dev/dl/">here</a> or install it from your package manager. The latest version of Go is recommended, although you may fall back to Go 1.19 should any issues arise in the future.

# 3. Get the Source Files
Download the source files as a zip from the homepage or `git clone` this repository. Next, navigate to the `src/` directory, where you will find the source file (`ZeeCrypt.go`). You will need this file, along with `go.mod` and `go.sum`, to compile ZeeCrypt.

# 4. Build From Source
Finally, build ZeeCrypt from source (run this from inside the `src/` directory):
- Windows: <code>go build -ldflags="-s -w -H=windowsgui -extldflags=-static" .</code>

Note: Make sure to set `CGO_ENABLED=1` if it isn't already. Also make sure **not** to name `ZeeCrypt.go` explicitly on the command line (e.g. `go build ZeeCrypt.go`) — Go only auto-links the `.syso` icon resource files when building the package as a whole (`.` or no argument), not when you list specific `.go` files.

# 5. Done!
You should now see a compiled executable (`ZeeCrypt.exe`) in your directory, with the app icon already embedded. You can run it by double-clicking or executing it in your terminal. That wasn't too hard, right? Enjoy!

# Running the tests
<code>go test ./...</code> (with `CGO_ENABLED=1`) runs headless end-to-end tests that drive the same code paths as the UI: round trips across every option, tampering/corruption and Reed-Solomon repair, cleanup of temporary files on failure, and compatibility with the v1.51 volumes in `testdata/`. Each encryption or decryption runs Argon2id with 1 GiB of memory, so the suite takes about a minute and needs a few GiB of free RAM.

# Updating the app icon
The icon is embedded automatically via `rsrc_windows_386.syso`/`rsrc_windows_amd64.syso` in this directory, which `go build` links in without any extra flags. If you change `images/lock.ico`, regenerate these files:
```
cd src
go tool go-winres make
```
This reads `src/winres/winres.json` (icon only — see below) and rewrites the `.syso` files to match the new icon.

# Manifest and version info
`src/winres/winres.json` also defines the app manifest (`RT_MANIFEST`, sourced from `dist/windows/manifest.xml`) and version info (`RT_VERSION`, shown in Explorer's file Properties dialog). These are **not** compiled into the `.syso` files above — this project links with cgo (for GLFW) via mingw, whose C runtime auto-links its own `default-manifest.o` into GUI executables, which conflicts with an embedded `RT_MANIFEST` at link time (`ld: .rsrc merge failure: multiple non-default manifests`). Version info alone doesn't hit this conflict, but it's kept alongside the manifest in the same file for a single source of truth.

Instead, CI (and release builds) patch the manifest and version info into the already-built exe as a separate step:
```
go tool go-winres patch --in winres/winres.json --no-backup ZeeCrypt.exe
```
When bumping `VERSION`, also update `file_version`/`product_version`/`FileVersion` in `src/winres/winres.json` to match.

# Signing releases
The in-app updater checks each release against an Ed25519 key built into the app (`releasePublicKey` in `ZeeCrypt.go`). While that's empty, updates are only checked against the SHA-256 in the release notes, which catches a broken download but not a tampered release. To turn signing on, once:

1. On a trusted machine, create the key: `go run ./cmd/zeecrypt-sign keygen release.key`. It prints the public key.
2. Put the public key in `releasePublicKey` and commit it.
3. Add the contents of `release.key` as an Actions secret named `ZEECRYPT_SIGNING_KEY` (ideally in an environment that needs manual approval). Then store `release.key` offline; losing it means shipping a new key with a release signed the old way, and anyone holding it can sign updates.

The release workflow then signs `ZeeCrypt.exe` and the MSI (`*.sig` assets) and fails if the secret is missing or doesn't match the public key. Anyone can check a download: `go run ./cmd/zeecrypt-sign verify <public key> <version> ZeeCrypt.exe` (with `ZeeCrypt.exe.sig` next to it).

## Adding the SLH-DSA release key (post-quantum, experimental)
Releases can carry an SLH-DSA-SHAKE-192s signature next to the Ed25519 one (`releaseSLHDSAKey` in `ZeeCrypt.go`). Once a build embeds that key, its updater installs a release only if **both** signatures verify; a release with either missing, invalid or swapped is rejected. The Ed25519 key above must stay set. Order matters, because builds can only check what they were built to check:

1. **Generate the key offline**, on a machine you trust: `go run ./cmd/zeecrypt-sign keygen-slhdsa release-slhdsa.key`. It prints the public key. The private key never goes in the repository, and should stay out of CI: GitHub Actions never needs it.
2. **Back it up** offline (two copies, separate places). Losing it strands every user on the last signed version, since no release could carry a valid second signature.
3. **Transition release.** Put the public key in `releaseSLHDSAKey`, bump `VERSION`, and publish that release signed with Ed25519 only (the normal CI signing, v1 `.sig`): the builds updating to it can't check an SLH-DSA signature yet, so this one release is trusted through Ed25519 alone. That is unavoidable, and the reason to do it while Ed25519 is still safe.
4. **Every release after that** is signed locally with both keys and its `.sig` files uploaded by hand. With `releaseSLHDSAKey` set the workflow only builds, and publishes a **draft** release (so users never see an unsigned one). Then, locally, with the CI artifacts downloaded next to each other:
   ```
   set ZEECRYPT_SIGNING_KEY=<contents of release.key>
   set ZEECRYPT_SLHDSA_KEY_FILE=release-slhdsa.key
   go run ./cmd/zeecrypt-sign sign <version> ZeeCrypt.exe ZeeCrypt-Installer.msi
   go run ./cmd/zeecrypt-sign verify <Ed25519 public key> <version> ZeeCrypt.exe <SLH-DSA public key>
   gh release upload <version> ZeeCrypt.exe.sig ZeeCrypt-Installer.msi.sig
   ```
   then publish the draft. Signing the Ed25519 half locally too keeps both private keys off GitHub; if you'd rather keep Ed25519 in CI, sign v1 in CI and still sign v2 locally, since the v2 file replaces the v1 `.sig`.

**Rotation.** To replace a key (or both), publish a release signed by the *old* keys (both, if the old build embeds both) whose source embeds the *new* public keys. Builds that update to it then trust the new keys. Don't discard the old private keys until nobody is expected to update from a build that embeds only the old ones.

**Verifying by hand.** `go run ./cmd/zeecrypt-sign verify <Ed25519 public key> <version> ZeeCrypt.exe` checks a v1 file; add the SLH-DSA public key as the last argument to require a v2 file with both signatures.

## Tests, speed and heat
`go test ./...` runs everything; add `-short` to skip the slow SLH-DSA signing tests. The Argon2 tests allocate 1 GiB each. To keep the machine cool, run them at low priority and one package at a time, e.g. on Windows PowerShell: `(Get-Process -Id $PID).PriorityClass='Idle'; $env:GOMAXPROCS=2; go test -p 1 ./...`.

CIRCL's own known-answer tests for FrodoKEM and SLH-DSA (the official vectors for the primitives used here): `go test -short github.com/cloudflare/circl/kem/frodo/... github.com/cloudflare/circl/sign/slhdsa` (run once with `go mod download` first).

Fuzzing (each a few minutes is plenty): `go test -run xxx -fuzz FuzzReadHeader ./volume`, `-fuzz FuzzParseBlock ./volume`, `-fuzz FuzzParsePublicKey ./keys`, `-fuzz FuzzUnmarshalIdentity ./keys`.
