> History prior to the ZeeCrypt fork belongs to the original [Picocrypt](https://github.com/Picocrypt/Picocrypt) project. New entries for ZeeCrypt will be added above this note going forward.

# v4.2.0 (Released 12/04/2026): Government (CNSA 2.0) strength level (EXPERIMENTAL, not independently reviewed)
<ul>
	<li>✓ Added: a fourth strength card, "Government (CNSA 2.0)", that uses only the algorithms in the US NSA's CNSA 2.0 list: AES-256 (CTR) with HMAC-SHA-384 on every block, HKDF-SHA-384, ML-KEM-1024 for people, ML-DSA-87 for signatures and PBKDF2-HMAC-SHA-512 for passwords. Files are labelled <code>v3.02</code>; older versions refuse them with "needs a newer ZeeCrypt". Opening one needs no setting.</li>
	<li>✓ Added: CNSA keys. "Choose people", "More" has a CNSA 2.0 keys card: create your ML-KEM-1024 + ML-DSA-87 keys, save a key file, add people from their key files, and use a shared secret per person. Identity files that hold CNSA keys are format 3 and can't be opened by older versions; identity files without them are written exactly as before.</li>
	<li>✓ Changed: re-wrap refuses new recipients from the other mode, so a file can't end up holding both standard and CNSA 2.0 stanzas. A reader refuses a mixed file as damaged.</li>
	<li>⚠ This is an algorithm-compliant mode, not a certified or validated product, and it has had no outside review. The algorithm list was checked against NSA's CNSA 2.0 advisory (Sep 2022) and FAQ (Dec 2024); those documents do not mention HMAC, HKDF or PBKDF2, so the key derivation and MAC choices are not confirmed by them. PBKDF2 is easier to attack than Argon2id, so use a long password. No security key, hidden-file mode or Extra strong in this mode.</li>
	<li>⚠ Not done: LMS/XMSS release signatures (CNSA 2.0 names them for software signing; release signatures stay Ed25519 + SLH-DSA). See <code>docs/plans/cnsa2-mode.md</code>.</li>
	<li>🔒 Updates: this build embeds the SLH-DSA release key. This release is signed with Ed25519 only, because earlier builds cannot check an SLH-DSA signature. Every release after it must carry both signatures, or the updater refuses it.</li>
	<li>✓ Format: standard (v3.00 and v3.01) files are unchanged and still open everywhere they did.</li>
</ul>

# v4.1.0 (Released 12/03/2026)
<ul>
	<li>✓ Changed: locked files now end in <code>.zee</code> instead of <code>.pcv</code> (for example <code>photo.jpg.zee</code>, <code>photo.jpg.zee.0</code> when split). Files ending in <code>.pcv</code> still open, and the file format is unchanged.</li>
	<li>✓ Changed: the installer registers <code>.zee</code> (and still <code>.pcv</code>) with ZeeCrypt, so double-clicking a locked file opens it in ZeeCrypt, and "Decrypt with ZeeCrypt" appears on both. Installing the update changes the double-click association; the portable exe does not set one.</li>
</ul>

# v4.0.1 (Released 12/03/2026)
<ul>
	<li>✓ Security: a legacy (Ed25519-only) signature is no longer shown under the name of a contact whose key is upgraded. Such a contact signs with Ed25519 and SLH-DSA together, so an Ed25519-only signature in their name could be forged by someone who broke Ed25519 alone (for example with a future quantum computer), which defeated the hybrid signatures. The window now says the signature can't be confirmed as from them. A genuine file signed before they upgraded shows the same message.</li>
	<li>✓ Added: a backup security key. "Add a backup security key (recommended)" is on by default under the security key switch: lock with your main key and then a second one, and either key with the password opens the file. A key that was already registered is refused ("that is the same security key"). The file format is unchanged. If you turn the backup off, the card warns that losing the key loses the file.</li>
	<li>✓ Added: "Add a backup security key" for existing files, in the "Lock for other people" window under "More": gives a file that was locked with one key a second key without locking it again.</li>
	<li>✓ Changed: the security key message after a cancelled or timed-out prompt now says the key "did not respond, was cancelled, or is not the right key" instead of blaming the key.</li>
	<li>✓ Changed: the README and Internals describe phone passkeys: use a hardware FIDO2 key.</li>
</ul>

# v4.0.0 (Released 12/02/2026): a new, simpler window
<ul>
	<li>✓ Changed: the whole window is redesigned for people who do not know the jargon. Two columns, numbered steps, a plain-language description under every option, and no cut-off text or hidden tooltips.</li>
	<li>✓ Changed: the security key is now one switch ("Also need my USB security key") with a short Plug in, PIN, Touch explanation, instead of a setting inside the public keys dialog.</li>
	<li>✓ Added: strength levels. Standard, Extra strong (the old Paranoid mode) and Maximum (Future-proof), which also requires everyone you lock for to have an upgraded Sharing ID. A live "What protects this file" box shows the cipher, password check, tamper check and public-key methods in use, and the Unlock screen shows how a file was protected.</li>
	<li>✓ Added: a "What is a Sharing ID?" button that explains Sharing IDs in plain words (the padlock and key, sending and receiving a file, backing up). The "Lock for other people" window now uses the same card layout as the rest of the window.</li>
	<li>✓ Fixed: Windows file and folder pickers could open behind the window; they are now brought to the front.</li>
	<li>✓ Added: "Choose a file..." and "Choose a folder..." buttons, a one-click "Make one for me" password, and a password strength bar.</li>
	<li>✓ Changed: public keys are called Sharing IDs, and a new Sharing ID is created upgraded (ML-KEM-1024 + FrodoKEM-640 + SLH-DSA).</li>
	<li>✓ Format: unchanged. Volumes made by 3.x open in 4.0 and the other way round.</li>
</ul>

# v3.1.0 (Released 12/02/2026): post-quantum hardening (EXPERIMENTAL, not yet independently reviewed)
<ul>
	<li>✓ Added: shared secrets. Two people who have exchanged a secret in person or on a USB stick can mix it into public-key encryption (generate, export, import and remove it per contact). The volume then stays secret even if every public-key algorithm fails. The secret never appears in the volume, and a wrong or missing one fails exactly like a wrong key. It lives in your identity file, so backing that up backs it up.</li>
	<li>✓ Added: triple-hybrid public keys. "Upgrade keys" adds ML-KEM-1024, FrodoKEM-640 and SLH-DSA keys to your identity, keeping the old ones. Senders use the strongest suite a contact's key supports: X25519 + ML-KEM-1024 + FrodoKEM-640, so an attacker must break three unrelated assumptions. Upgraded public keys are about 20 KB and are shared as <code>.pub</code> files; the short <code>zeecrypt1…</code> key still works for older versions. Adding someone's upgraded key upgrades the matching contact in place.</li>
	<li>✓ Added: hybrid sender signatures. An upgraded identity signs with Ed25519 and SLH-DSA-SHAKE-128s together; a volume counts as signed only if both verify, and no signer name is shown when either fails. Signatures from older versions still verify and are labelled "legacy signature". Signing takes about 0.7 s longer.</li>
	<li>✓ Added: post-quantum release signatures. Releases can carry an SLH-DSA-SHAKE-192s signature next to the Ed25519 one; once the key is embedded in a build, that build's updater installs a release only if both verify. <code>zeecrypt-sign</code> gained <code>keygen-slhdsa</code>, hybrid <code>sign</code> and <code>verify</code>.</li>
	<li>✓ Added: re-wrap. Give an existing volume new recipients without re-encrypting its data. It can't protect copies of the old volume that someone already holds, and drops a sender signature (which covers the recipients).</li>
	<li>✓ Format: volumes that use any of the above are written as format v3.01, which v3.0.0 refuses with "needs a newer ZeeCrypt" before reading further. Volumes that only use v3.0.0 features are still v3.00 and open in v3.0.0. Identity files that haven't been upgraded and have no shared secrets are still written in the v3.0.0 format. Everything v3.0.0 can open still opens.</li>
	<li>✓ Security: the public-key fingerprint now covers every component key (it used to hash only the Ed25519 key, so swapping the encryption keys left it unchanged). Keys show whether they are legacy or upgraded.</li>
	<li>✓ Security: a volume that no key opens and that holds a stanza type this version doesn't know now says it needs a newer ZeeCrypt, instead of "wrong password". Stanzas are size-capped when parsed, and identity files carry a format version.</li>
	<li>✓ Requires Go 1.25 to build (<code>github.com/cloudflare/circl</code> v1.6.5 for FrodoKEM and SLH-DSA).</li>
	<li>⚠ None of this has been audited. FrodoKEM-640 is security category 1; no maintained Go implementation of FrodoKEM-976/1344, Classic McEliece or HQC at level 3 or 5 was available, so the suite can gain a stronger third KEM later under a new suite ID. See <code>docs/plans/pq-hardening-design.md</code>.</li>
</ul>

# v3.0.0 (Released 11/13/2026)
<ul>
	<li>✓ Added: security keys as a second factor. A volume can require a FIDO2 key (hmac-secret, through Windows' built-in WebAuthn) as well as its password. Needs Windows 11 22H2+ and a key with a PIN.</li>
	<li>✓ Added: public-key encryption. Create an identity (a key pair in a password-protected file), share your public key, keep contacts, and encrypt to one or more people's public keys, with or without a password. Keys combine X25519 with ML-KEM-768 (post-quantum).</li>
	<li>✓ Added: sender signatures. Volumes can be signed with your identity; decryption shows who signed (a contact's name, or an unknown key's fingerprint) and warns about invalid signatures. The signature is only visible to recipients and can't be carried over to a re-encrypted copy.</li>
	<li>✓ New volume format (v3). Volumes made with earlier versions still open, but v2.x and earlier can't open v3 volumes.</li>
	<li>✓ Security: fixes PCC-004 (decrypt-then-verify), the last open finding from the Picocrypt audit. Data is split into chunks that are each authenticated before being decrypted, so damaged or modified data never reaches the output, and a volume can't be truncated or reordered without detection.</li>
	<li>✓ Security: comments are now authenticated (still readable without the password, but changing them is detected).</li>
	<li>✓ The data is encrypted under a random file key that the header wraps for each way of opening the volume, which is what makes public-key recipients and hardware keys possible.</li>
	<li>✓ Reed-Solomon repair now happens per chunk, as the file is read, instead of in a second pass over the whole file.</li>
	<li>✓ Added: signed updates. Once the release key is set up (see <code>src/README.md</code>), every release's <code>ZeeCrypt.exe</code> and MSI carry an Ed25519 signature, and the updater refuses an update without a valid one. The signature covers the version, so an old release can't be served as a new one. Until then, updates are checked against their published checksum as before.</li>
	<li>✓ Added: compression levels (Fast, Balanced, Maximum) using zstd, several times faster than the old Deflate at a better ratio. Compressed files go into a <code>.tar.zst</code> archive, which Windows 11 Explorer and 7-Zip open natively; without compression a plain zip is still used. Auto unzip extracts <code>.tar.zst</code> archives too, rejecting links, devices and paths outside the folder.</li>
	<li>✓ Added: "Encrypt with ZeeCrypt" (files and folders) and "Decrypt with ZeeCrypt" (<code>.pcv</code> files) in Explorer's right-click menu, next to "Open with ZeeCrypt". "Encrypt" also works on a <code>.pcv</code> file from the command line (<code>--encrypt</code>), to encrypt a volume again with another key.</li>
	<li>✓ Added: ZeeCrypt now runs as a single window. Opening more files from Explorer while it's open sends them to the existing window, and selecting several files in Explorer opens them together instead of in separate windows.</li>
	<li>✓ Fixed: the installer's right-click entries passed the path unquoted, so paths containing spaces could open the wrong thing.</li>
	<li>✓ Security: the header no longer stores a SHA3-256 hash of the keyfile key (the field is written as zeros). It let anyone test keyfile guesses at hash speed, independently of the password; the header HMAC already verifies keyfiles. As a result, a wrong password and wrong keyfiles now show the same message. Volumes from earlier versions still open. <strong>v2.0.0 can't open keyfile volumes made by this version</strong> (it reports "Incorrect keyfiles").</li>
	<li>✓ Security: deniability now requires a password. Its layer is keyed by the password alone, so with keyfiles only, anyone could remove it and reveal the volume header.</li>
	<li>✓ Security: unordered keyfiles with identical contents (e.g. a copy under another name) are refused when encrypting. They're XORed together, so they cancelled out and silently stopped protecting the volume.</li>
	<li>✓ Security: copied and generated passwords are kept out of Windows clipboard history and cloud clipboard sync, and cleared from the clipboard after 30 seconds.</li>
	<li>✓ Security: if adding deniability fails part-way, the volume without its deniability layer is no longer left on disk.</li>
	<li>✓ Fixed: dropping files into the window during an operation reset the state the operation was using, which could crash the app or corrupt the output. Drops are now ignored until it finishes.</li>
	<li>✓ Fixed: recursive mode silently overwrote existing files (e.g. a folder with both <code>a.txt</code> and <code>a.txt.pcv</code> overwrote each with the other). Files whose output already exists are now skipped, and a summary shows how many were skipped or failed.</li>
	<li>✓ Fixed: dropping something new while a large folder was still being scanned could mix the two selections and allow starting with a partial file list; with "Delete files", folders could be deleted with files that were never encrypted.</li>
	<li>✓ Fixed: encrypting multiple files with deniability deleted an existing <code>&lt;output name&gt;.zip</code> file next to the volume.</li>
	<li>✓ Fixed: "Delete volume" no longer deletes a volume that failed verification and was force-decrypted, so it can be retried.</li>
	<li>✓ Fixed: ordinary file errors (an output open in another program, a full disk, a file that can't be deleted) now show a message instead of crashing the app, which could leave unverified plaintext behind.</li>
	<li>✓ Fixed: splitting deleted any file named like <code>&lt;volume&gt;.pcv.*</code>, not just old numbered chunks.</li>
	<li>✓ Fixed: items dropped from different folders (e.g. Explorer search results) produced zips with full paths that couldn't be auto-unzipped; same-named files are now renamed instead of clashing. Empty folders are now kept.</li>
	<li>✓ Fixed: auto unzip rejected legitimate names containing <code>..</code> (e.g. <code>a..b.txt</code>), now checks for enough free space first, restores file dates, and closes each file as it goes.</li>
	<li>✓ Fixed: "Save output as" cut the name at its first dot ("backup.2026.11" became "backup").</li>
	<li>✓ Fixed: files like <code>x.pcv.2024x</code> were mistaken for split chunks; a truncated header now reports "too short" instead of "damaged"; the speed readout was about 5% too high; a file name starting with <code>-</code> passed on the command line no longer exits the app; a failed folder scan no longer leaves the window disabled.</li>
	<li>✓ Updater: refuses to replace an MSI-installed copy (Program Files), which needs admin rights and would leave the install record stale; update those with the new installer.</li>
	<li>✓ Build: release and PR workflows pin actions to commit SHAs and Go to a minor version, verify the UPX download's checksum, and run the tests before releasing; the PR workflow's token is read-only.</li>
</ul>

# v2.0.0 (Released 09/24/2026)
<ul>
	<li>✓ Version scheme changed to three-part semantic versioning (2.0.0). The major bump reflects the keyfile volume format change below; the in-app updater and installer both upgrade cleanly from v1.51.</li>
	<li>✓ Security: the header HMAC subkey is now derived after the keyfile key is mixed in. Previously a keyfile-only volume's header HMAC depended only on an empty password, so anyone could tamper with its header and recompute a valid HMAC. Because the data MAC doesn't cover the nonce, a tampered nonce then decrypted "successfully" to garbage. This is a breaking change for keyfile volumes only: decrypt keyfile volumes made with v1.50/v1.51 using your existing v1.51 before upgrading, then re-encrypt. Older releases are no longer published. Password-only volumes are unaffected.</li>
	<li>✓ Security: a failed decryption (damaged or modified data) now deletes the partially decrypted <code>.incomplete</code> file. Previously it was left on disk with unauthenticated plaintext, and the file chosen for overwriting was deleted instead.</li>
	<li>✓ Security: a failed or cancelled decryption of a deniable volume no longer leaves the unwrapped <code>.tmp</code> file (which has a readable header) next to the volume.</li>
	<li>✓ Fixed: the Reed-Solomon repair pass crashed on deniable volumes and always failed on split volumes. It now reuses the already recombined/unwrapped input.</li>
	<li>✓ Fixed: crashes when decrypting a Reed-Solomon volume with a corrupted final padding byte or a truncated/appended tail, and when a file too short to be a volume is treated as deniable.</li>
	<li>✓ Fixed: cancelling or running out of space while splitting now removes the partial <code>.incomplete</code> chunks.</li>
	<li>✓ Fixed: the update prompt no longer opens over a running operation, and "Update Now" can't exit while one is in progress.</li>
	<li>✓ Fixed: decrypting a deniable volume that needs keyfiles without selecting any shows a message instead of crashing.</li>
	<li>✓ Fixed: pressing Enter during an operation could start a second one on the same files at the same time.</li>
	<li>✓ Fixed: an existing file with the name of a temporary file (<code>*.tmp</code>) is no longer overwritten or deleted; you're asked to remove it instead. Cleanup only ever deletes files the app created itself.</li>
	<li>✓ Fixed: splitting a file whose name contains <code>[</code>, <code>*</code> or <code>?</code> deleted the volume and left its chunks unusable.</li>
</ul>

# v1.51 (Released 08/02/2026)
<ul>
	<li>✓ Added Explorer right-click integration: a single "Open with ZeeCrypt" entry for files and folders. The app already auto-detects encrypt vs. decrypt from what's opened, so there's no separate Encrypt/Decrypt entry to guess wrong. Multi-select launches one instance with every selected path passed along.</li>
	<li>✓ Added a version display at the bottom of the window. Clicking it checks the latest GitHub release (only when clicked - no automatic/background network requests) and, if a newer version is available, shows the release notes with an explicit "Update Now" button.</li>
	<li>✓ Updating downloads the new build, verifies its SHA-256 checksum against what's published in the release notes, and aborts if it doesn't match, before replacing the running executable and relaunching.</li>
</ul>

# v1.50 (Released 08/02/2026)
<ul>
	<li>✓ Security: replaced the header's bare SHA3-512 hash of the encryption key with an HMAC-SHA3-512 of the header (flags, salts, IVs), keyed by an independent password-derived subkey. This authenticates the header against tampering in addition to verifying the password (fixes PCC-001 and PCC-006 from the Picocrypt security audit). This is a breaking format change: v1.50 cannot open volumes from Picocrypt or earlier ZeeCrypt versions.</li>
	<li>✓ Security: fixed a crash when previewing a dropped file whose comment-length header field had been corrupted or tampered with to a negative value (fixes PCC-002).</li>
	<li>✓ Improved: encrypting with a comment over 99,999 characters now shows a status message and aborts cleanly instead of crashing the app (fixes PCC-005).</li>
	<li>✓ The "comments are not encrypted" tooltip now also notes that comments aren't tamper-protected.</li>
	<li>ℹ PCC-003 (unchecked RNG error) and PCC-005 (unbounded comment length silently corrupting volumes) were already fixed upstream before this fork. PCC-004 (decrypt-then-verify) remains open — see Internals.md for why and what mitigates it today.</li>
</ul>

# v1.49 (Released 08/03/2025)
<ul>
	<li>✓ Update macOS icon to fit better</li>
	<li>✓ Added support for Cyrillic characters (https://github.com/Picocrypt/giu/pull/1), thanks <a href="https://github.com/Retengart">@Retengart</a></li>
	<li>✓ upx Linux binary in addition to Windows, update upx version for Windows</li>
</ul>

# v1.48 (Released 04/18/2025)
<ul>
	<li>✓ Allow pressing 'Enter' key to press Start/Process button</li>
	<li>✓ Update "Encrypt" button to "Zip and Encrypt" if multiple files</li>
	<li>✓ Give user estimated required free disk space in status label</li>
	<li>✓ Encrypt previously unencrypted temporary zip files</li>
	<li>✓ Add `.incomplete` to filenames while work is in progress</li>
	<li>✓ Use `encrypted-*.zip.pcv` output name instead of `Encrypted.zip.pcv`</li>
	<li>✓ Use 0700 permissions when auto unzipping and creating folders</li>
	<li>✓ Handle many more errors in the code where they were ignored previously</li>
</ul>

# v1.47 (Released 02/19/2025)
<ul>
	<li>✓ No code changes, just build on newly released Go 1.24</li>
	<li>✓ Reintroduce the Windows installer made using Inno Setup</li>
</ul>

# v1.46 (Released 01/29/2025)
<ul>
	<li>✓ Added Picocrypt version to the window title</li>
	<li>✓ Added ability to automatically unzip archives upon decryption</li>
</ul>

# v1.45 (Released 12/05/2024)
<ul>
	<li>✓ Bumped GitHub Actions Ubuntu 22 -> 24 and macOS 14 -> 15</li>
</ul>

# v1.44 (Released 11/09/2024)
<ul>
	<li>✓ No changes, just updated dependencies</li>
</ul>

# v1.43 (Released 09/11/2024)
<ul>
	<li>✓ No changes, just updated dependencies</li>
</ul>

# v1.42 (Released 09/03/2024)
<ul>
	<li>✓ <strong>Security audit by Radically Open Security has concluded! No major security issues were found🥳</strong></li>
	<li>✓ Panic if crypto/rand.Read fails</li>
	<li>✓ Assume host machine is trusted, make notes in documentation accordingly</li>
	<li>✓ Handle edge cases regarding comments</li>
</ul>

# v1.41 (Released 08/30/2024)
<ul>
	<li>✓ Move all external packages to under Picocrypt organization</li>
</ul>

# v1.40 (Released 08/10/2024)
<ul>
	<li>✓ Allow "Open with Picocrypt" to work; you can drop files and folders onto the executable now!</li>
</ul>

# v1.39 (Released 08/07/2024)
<ul>
	<li>✓ Disable comments if deniability is enabled</li>
</ul>

# v1.38 (Released 08/03/2024)
<ul>
	<li>✓ Remove periods from the end of labels</li>
</ul>

# v1.35 - v1.37 (Released 07/08/2024)
<ul>
	<li>✓ Various small releases to get workflows running and automated builds released</li>
	<li>✓ Reduce keyfile generator's output size from 1 KiB -> 32 bytes since 32 bytes is enough</li>
</ul>

# v1.34 (Released 04/29/2024)
<ul>
	<li>✓ New CLI with support for files, folders, globs, paranoid mode, and Reed-Solomon</li>
	<li>✓ Migrate github.com/HACKERALERT/crypto back to golang.org/x/crypto</li>
	<li>✓ Distribute raw Linux binary instead of AppImage for better portability</li>
	<li>✓ Distribute macOS binaries for both Intel and Apple silicon</li>
</ul>

# v1.33 (Released 06/27/2023)
<ul>
	<li>✓ Add tooltip warning that comments are not encrypted (#164)</li>
	<li>✓ Hash keyfiles in chunks to reduce memory usage (#168)</li>
	<li>✓ Prevent using identical keyfiles under different filenames (#170)</li>
</ul>

# v1.32 (Released 04/28/2023)
<ul>
	<li>✓ Added a command-line interface</li>
	<li>✓ Use Debian 11 as the base for the AppImage instead of Debian 10</li>
	<li>✓ Include software rendering DLLs in the Paranoid Pack for future proofing</li>
	<li>✓ Add plausible deniability and recursive encryption</li>
	<li>✓ Added an installer for Windows (made using Inno Setup)</li>
</ul>

# v1.31 (Released 11/18/2022)
<ul>
	<li>✓ Force software OpenGL rendering on macOS</li>
	<li>✓ Use native clipboard APIs instead of external package (removes need for xclip)</li>
	<li>✓ Revert using system temporary folder due to size issues</li>
</ul>

# v1.30 (Released 09/24/2022)
<ul>
	<li>✓ Improve tooltip word choice</li>
	<li>✓ Add FAQ to README</li>
	<li>✓ Fix scaling issue when moving between monitors with different DPIs (on Windows)</li>
	<li>✓ Strip periods from custom output filename to prevent file extension problems</li>
	<li>✓ Minor tweaks to keyfile modal</li>
	<li>✓ Use temporary .zip file to prevent overwriting when encrypting</li>
	<li>✓ Check if files already exist when recombining and splitting to prevent overwriting</li>
	<li>✓ Show ".*" in the output box if splitting</li>
	<li>✓ Skip temporary and inaccessible files when combining/compressing</li>
	<li>✓ Improve file scanning performance by precomputing total size</li>
	<li>✓ Stability improvements and fixes for edge cases</li>
	<li>✓ Check for clipboard support on Linux</li>
</ul>

# v1.29 (Released 05/23/2022)
<ul>
	<li>✓ Review/improve Internals.md</li>
	<li>✓ Add option to compress when encrypting a single file</li>
	<li>✓ Check for errors when not enough disk space</li>
	<li>✓ Show MiB/GiB instead of M/G in the input label to prevent confusion</li>
	<li>✓ Minor consistency improvements</li>
</ul>

# v1.28 (Released 05/16/2022)
<ul>
	<li>✓ Fix bug when decrypting a splitted volume with a custom output name and "Delete files" selected</li>
	<li>✓ Improve responsiveness of cancel button (instant cancel when pressed instead of delays)</li>
	<li>✓ Software OpenGL rendering on Windows (for Windows on ARM compatibility and older hardware)</li>
	<li>✓ Progress, speed, and ETA for combining/compressing files, recombining files, and splitting files</li>
	<li>✓ Improve overall IO performance</li>
	<li>✓ Much smoother Reed-Solomon decryption flow, slightly better performance</li>
	<li>✓ Major code cleanups and organizing</li>
	<li>✓ <i>Much better</i> file permission handling</li>
	<li>✓ Numerous minor fixes and improvements</li>
	<li>✓ Improve Reed-Solomon performance (only rebuild data if corruption is detected)</li>
	<li>✓ `gofmt` and `go mod tidy` all dependencies</li>
	<li>✓ Fix bad pointer issue when running with `-race`</li>
	<li>✓ Fix focus bug where input boxes are not cleared if they are focused when file is dropped</li>
	<li>✓ Fix bug on Windows where copying from the password field using Ctrl+C and then pasting with the "Paste" button would cause a crash</li>
	<li>✓ Make sure at least one password characters category is checked when generating</li>
	<li>✓ Use `desktop-file-validate` to find and remove deprecated fields and fix invalid ones in the .desktop for .deb and AppImage</li>
	<li>✓ .deb and AppImage optimizations, reliability improvements</li>
	<li>✓ Snapcraft uses software OpenGL rendering as well now</li>
	<li>✓ Statically linked libc6, etc. for best cross-platform compatibility for Snapcraft</li>
	<li>✓ Added NO_AT_BRIDGE=1 to Snapcraft to fix an issue on Arch Linux (#75)</li>
	<li>✓ Clean up unnecessary files in dependencies</li>
	<li>✓ Sign executables with OpenPGP</li>
</ul>

# v1.27 (Released 05/02/2022)
<ul>
	<li>✓ Input validation for split size</li>
	<li>✓ Ability to split into a custom number of total chunks in addition to by size</li>
	<li>✓ Fix issue with long comments</li>
	<li>✓ Deprecate Snapcraft and provide a .deb and AppImage instead</li>
</ul>

# v1.26 (Released 04/18/2022)
<ul>
	<li>✓ Fix a race condition</li>
	<li>✓ Fix invalid pointer crash when decrypting files >256GB</li>
	<li>✓ UI improvements and tweaks</li>
	<li>✓ Fix crash on Windows when saving to the root directory of a drive</li>
	<li>✓ Max file size limit removed! Picocrypt can now encrypt files of unlimited size instead of being capped at 256 GiB</li>
	<li>✓ Shows total input size along with input label</li>
	<li>✓ Update to GLFW 3.3.6 for better stability</li>
</ul>

# v1.25 (Released 04/13/2022)
<ul>
	<li>✓ Improve Internals documentation (header format, etc.)</li>
	<li>✓ Save as and keyfile file dialog now opens in the same directory as dropped files</li>
	<li>✓ Improvements for long file names</li>
	<li>✓ Minor UI improvements and fixes</li>
</ul>

# v1.24 (Released 04/02/2022)
<ul>
	<li>✓ Fixed layout bug that allowed scrolling within window</li>
	<li>✓ Optimize dependencies</li>
	<li>✓ Numerous code and UI optimizations, including better comments</li>
	<li>✓ Keyfile modal will recenter automatically upon dropping a keyfile</li>
	<li>✓ Fix modals moving around randomly when open and closed numerous times</li>
	<li>✓ Fixed: Progressbar modal moves around weirdly sometimes</li>
	<li>✓ Better error handling</li>
	<li>✓ Show compression speed and percentage</li>
	<li>✓ Smoothen splitting file and recombing file progress bars</li>
	<li>✓ Finish adding tooltips</li>
</ul>

# v1.23 (Released 03/19/2022)
<ul>
	<li>✓ Removed the checksum generator to get back on track with original Picocrypt ideology</li>
	<li>✓ Cleaned up and optimized code</li>
	<li>✓ Compiled with MinGW GCC11 instead of TDM-GCC, Go 1.18 instead of Go 1.17</li>
	<li>✓ Picocrypt no longer checks for new versions, so no network requests are ever made</li>
</ul>

# v1.22 (Released 12/22/2021)
<ul>
	<li>✓ Remove fast mode, as a change for the normal mode will make fast mode obselete</li>
	<li>✓ For normal mode, change HMAC-SHA3 to a keyed Blake2b</li>
</ul>

# v1.21 (Released 11/19/2021)
<ul>
	<li>✓ Remove file shredder because it won't be very effective in the future</li>
	<li>✓ Fix minor temporary file bug</li>
	<li>✓ Improve decryption UI</li>
</ul>

# v1.20 (Released 11/12/2021)
<ul>
	<li>✓ Fix keyfile modal UI layout</li>
	<li>✓ Fix keyfile modal typo</li>
	<li>✓ Fix minor keyfile bug</li>
	<li>✓ Improve shredding window layout</li>
	<li>✓ Fork all dependencies and recursive dependencies into "offline" repos for hardening and better stability</li>
	<li>✓ Fix UI scaling issues</li>
	<li>✓ Fix high DPI layout issues</li>
	<li>✓ Optimize zip compressor</li>
</ul>

# v1.19 (Released 09/26/2021)
<ul>
	<li>✓ UI scaling hotfix</li>
</ul>

# v1.18 (Released 09/24/2021)
<ul>
	<li>✓ Make UI more consistent (minor DPI issues)</li>
	<li>✓ Fix crashing when OS denies permission to access file</li>
	<li>✓ Fixed bug where file object was not closed properly</li>
	<li>✓ Encryption/decryption file naming and extension bugs</li>
	<li>✓ Many fixes, optimizations, and linting</li>
</ul>

# v1.17 (Released 09/04/2021)
<ul>
	<li>✓ (abandoned due to UI issues with ASCII codes >128) Extended ASCII set in password generator</li>
	<li>✓ Tooltips for all advanced options</li>
	<li>✓ Localization support (use system default where possible)</li>
	<li>✓ Auto detect system locale, fallback to English</li>
	<li>✓ Fix ETA negative number bug</li>
	<li>✓ Add clear button to password field</li>
	<li>✓ Multiple keyfiles support and DND</li>
	<li>✓ Option to require specific keyfile order</li>
	<li>✓ Keyfile generator</li>
	<li>✓ Bug: Red error label shown in main window during successful decryption after selecting incorrect keyfiles</li>
	<li>✓ Prevent duplicate keyfile</li>
	<li>✓ Add a select keyfile button</li>
	<li>✓ Make sure only one of "Fast mode" and "Paranoid mode" can be enabled</li>
	<li>✓ Fix bug where metadata says "read-only", but the textbox is modifiable</li>
	<li>✓ Add option to delete encrypted files after decryption</li>
</ul>
<strong>Note: v1.17 will be incompatible with all previous releases!</strong>

# v1.16 (Released 08/11/2021)
<ul>
	<li>✓ Fixed bug when entering a wrong password when decrypting a splitted file</li>
	<li>✓ Fixed bug where an existing file is delete when a wrong password is used</li>
	<li>✓ The password generator is now customizable</li>
	<li>✓ Make keyfile support more reliable (keyfile now out of Beta)</li>
	<li>✓ Fix keyfile user flow issue</li>
	<li>✓ Bug fixes</li>
	<li>✓ UI fixes improvements</li>
</ul>

# v1.15 (Released 08/09/2021)
<ul>
	<li>✓ Add cancel button to file shredder and custom number of passes</li>
	<li>✓ Password generator</li>
	<li>✓ Make password strength circle start at top</li>
	<li>✓ Fix shredder UI bugs</li>
</ul>

# v1.14 (Released 08/07/2021)
<ul>
	<li>✓ Low-severity security fix for the recently discovered partitioning oracle attacks</li>
	<li>✓ Move from Monocypher to Go's standard supplemental ChaCha20 in favour of the latter being stateful</li>
	<li>✓ Add SHA3 (normal mode) and BLAKE2b (fast mode) as HMAC to replace Poly1305 and prevent partitioning oracle attacks</li>
	<li>✓ Removed ~100 lines of unnecessary code now that Picocrypt uses Go's ChaCha20 (cleaner and stabler code)</li>
	<li>✓ Added window icons</li>
	<li>✓ Switch to a new Reed-Solomon encoder that automatically corrects errors</li>
	<li>✓ Add a "Paranoid mode", which will use the Serpent cipher in addition to XChaCha20</li>
	<li>✓ Cleaner code with plenty of comments for people taking a look</li>
	<li>✓ Metadata is now Reed-Solomon encoded (everything bit of header data is now RS-encoded for redundancy)</li>
	<li>✓ Reed-Solomon checkbox is now enabled and Reed-Solomon works</li>
	<li>✓ Implemented Dropbox's zxcvbn password strength checker</li>
	<li>✓ Removed paranoid shredding as it is too hard to implement correctly and not cross platform</li>
	<li>✓ Fixed Windows zip extract error notice that doesn't appear in 7-Zip (edit: it was a backslash issue)</li>
	<li>✓ Optional shred temporary files checkbox</li>
	<li>✓ Remove BLAKE3 from the checksum generator tab, as it has no practical use and requires a non-standard library</li>
	<li>✓ Advanced options are shown dynamically depending on whether encrypting or decrypting</li>
	<li>✓ Window closing disabled during encryption/decryption/shredding to prevent leakage of temporary files</li>
	<li>✓ Reduce padding of metadataLength from 10 to 5 (you probably won't type more than 99999 metadata characters)</li>
	<li>✓ Use regex to check if an input file is a valid Picocrypt volume or not during decryption</li>
	<li>✓ Improved user flow as well as fix UI bugs</li>
	<li>✓ Code optimizations</li>
	<li>✓ Many bug fixes/stability improvments</li>
</ul>
<strong>Note: v1.14 will be incompatible with all previous releases!</strong>

# v1.13 (Released 5/29/2021)
<ul>
	<li>✓ Picocrypt has been ported from Python to Go, thus completely rewritten</li>
	<li>✓ Added fast mode, which can achieve ~250MB/s</li>
	<li>✓ Added file shredder and file checksum generator</li>
	<li>✓ Automatically checks for newer versions</li>
	<li>✓ Added file chunking support</li>
</ul>
<strong>Note: v1.13 will be incompatible with all previous releases!</strong>

# v1.12.1 (Released 04/11/2021)
<ul>
	<li>✓ Fixed a bug that caused "Secure wipe" feature to show "Unknown error" when done</li>
</ul>

# v1.12 (Released 04/07/2021)
<ul>
	<li>✓ Beautiful UI</li>
	<li>✓ More than x2 as fast as previous versions</li>
	<li>✓ Add cancel button to cancel encryption/decryption</li>
	<li>✓ (Bug) Delete existing file only if password is correct</li>
	<li>✓ Minor aesthetic fixes</li>
	<li>✓ Complete rewrite from scratch, to ensure reliability and security</li>
	<li>✓ Better anti-corruption (re-defined header format)</li>
	<li>✓ Switch to Argon2d instead Argon2id for better security</li>
	<li>✓ Switch from SHA3 to BLAKE3 for corruption check</li>
	<li>✓ Better user flow</li>
</ul>
<strong>Note: v1.12 will be incompatible with all previous releases!</strong>

# v1.11 (Released 03/23/2021)
<ul>
	<li>✓ Much more secure wipe via <code>sdelete64</code> for Windows, <code>shred</code> for Linux, and <code>rm -P</code> for MacOS</li>
	<li>✓ Much more beautiful UI for macOS</li>
	<li>✓ Robust secure wipe support for drag and dropped files/folders</li>
	<li>✓ Only open input files in read mode, since write mode is unnecessary</li>
	<li>✓ Clean up source code, add better comments</li>
	<li>✓ Drag and drop support (multiple files, a folder, a file and a folder, etc.)</li>
</ul>
