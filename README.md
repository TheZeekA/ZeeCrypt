<p align="center"><img align="center" src="/images/zeecrypt-logo-scaled.png" width="512" alt="ZeeCrypt"></p>

ZeeCrypt is a very small, very simple, yet very secure encryption tool that you can use to protect your files. It's a Windows-only fork of [Picocrypt](https://github.com/Picocrypt/Picocrypt), designed to be the <i>go-to</i> tool for file encryption, with a focus on security, simplicity, and reliability. ZeeCrypt uses the secure XChaCha20 cipher and the Argon2id key derivation function to provide a high level of security.

🚀 **This repo is actively maintained.** Unlike the original (now-archived) Picocrypt, ZeeCrypt is under active development — bug reports, feature requests, and suggestions are welcome, so feel free to open an issue. See [CONTRIBUTING.md](CONTRIBUTING.md) if you'd like to contribute code, and [SECURITY.md](SECURITY.md) to report a vulnerability.

> [!IMPORTANT]
> ### Protected against future quantum computers
> Today's most common way of sharing encrypted files, locking them with a public key, could one day be broken by a powerful quantum computer. Worse, someone could copy your encrypted files now and unlock them years from now. ZeeCrypt is built to resist that:
> - **Passwords and keyfiles** already stand up to quantum computers, as long as the password is long and random.
> - **Public keys** are locked with two or three different kinds of lock at once (today's kind plus newer quantum-resistant ones). An attacker would have to break all of them.
> - **Optional shared secret:** you and a contact can swap a secret in person. Files stay private even if every public-key lock were broken.
> - **Signatures** ("this file came from me") also use a quantum-resistant method alongside the usual one.
>
> **Why now:** v3.1.0 was prompted by [Anthropic's announcement](https://www.malwarebytes.com/blog/ai/2026/12/can-ai-break-post-quantum-encryption-heres-what-anthropic-found) (around 1 December 2026) that one of its unreleased Claude models found a new quantum algorithm against *structured lattices*, the maths underneath the ML-KEM and ML-DSA standards. It needs a quantum computer that doesn't exist, and is far too inefficient to be a practical threat today. Anthropic and independent experts say current encryption remains safe, but it lowers long-term confidence in structured lattices. So v3.1.0 stops relying on any single kind of lock: public-key volumes can also mix in a different kind of lattice (FrodoKEM), plus a shared secret that no public-key maths can break.
>
> The newest options are **experimental** and haven't been independently reviewed yet. [Read the technical details](#quantum-details).

## What's new in v3.1.0
Post-quantum hardening, prompted by the announcement above (all of it **experimental**):
- **Triple-hybrid public keys:** "Upgrade keys" adds ML-KEM-1024 and FrodoKEM-640 next to X25519, so an attacker must break three unrelated assumptions.
- **Shared secrets:** a per-contact secret you hand over in person is mixed into every volume, so it stays private even if every public-key algorithm fails.
- **Hybrid signatures:** Ed25519 together with SLH-DSA (hash-based, not lattice-based); both must verify.
- **Re-wrap:** give an existing volume new recipients without re-encrypting it.
- **Signed releases:** releases and updates are now signed with Ed25519.

Volumes that use these features (format v3.01) can't be opened by v3.0.0, which says it needs a newer version; volumes that don't use them still open there. See [Compatibility and upgrading](#compatibility-and-upgrading) and the [Changelog](Changelog.md).

## What's new in v3.0.0
- **Public keys:** encrypt to people's public keys instead of sharing a password, with post-quantum protection (X25519 + ML-KEM-768).
- **Signatures:** sign volumes so recipients know they came from you (Ed25519).
- **Security keys:** require a YubiKey or other FIDO2 key as well as the password.
- **Stronger format:** every chunk of data is verified before it's decrypted, and comments can't be changed without detection.
- **zstd compression**, **Explorer "Encrypt with" / "Decrypt with" entries**, and **signed updates**.

Volumes made with v3.0.0 can't be opened by earlier versions; see [Compatibility and upgrading](#compatibility-and-upgrading) and the [Changelog](Changelog.md).

<br>
<p align="center"><img align="center" src="/images/screenshot.png" width="318" alt="ZeeCrypt"></p>

# Downloads

ℹ️ **You are highly recommended to read through the [Features](#features) section below to fully understand the features and limitations of ZeeCrypt before using it.** ℹ️

Make sure to only download ZeeCrypt from this repository. When sharing ZeeCrypt with others, be sure to link to this repository to prevent any confusion.

## Windows
To download the latest, standalone, and portable executable for Windows, click <a href="https://github.com/TheZeekA/ZeeCrypt/releases/latest/download/ZeeCrypt.exe">here</a>.

If you use ZeeCrypt frequently, you can also download the [installer](https://github.com/TheZeekA/ZeeCrypt/releases/latest/download/ZeeCrypt-Installer.msi) for Start Menu and Desktop shortcuts, automatic file extension association, and right-click "Open with ZeeCrypt", "Encrypt with ZeeCrypt" and "Decrypt with ZeeCrypt" entries in Explorer (on Windows 11, under "Show more options"). This installs to Program Files, so it requires administrator privileges (a UAC prompt) during installation.

If your antivirus flags ZeeCrypt as a virus, please report it as a false positive to help everyone.

ZeeCrypt targets Windows 11 only; it is not built or tested for macOS or Linux.

## Compatibility and upgrading
- **v3.1.0 volumes that use the new post-quantum features** (upgraded keys, shared secrets, hybrid signatures) are format v3.01 and can't be opened by v3.0.0; it stops with "needs a newer ZeeCrypt". Volumes that only use v3.0.0 features stay v3.00 and open in both. Everything v3.0.0 and earlier made still opens in v3.1.0.
- **v3.0.0 introduces a new volume format (v3).** v3.0.0 opens all your existing volumes, but volumes it creates can't be opened by v2.x or earlier. If you share volumes with someone, make sure they upgrade too.
- **Upgrading to v2.0.0 from v1.50 or v1.51:** volumes that use keyfiles can't be opened by v2.0.0 (a security fix changed how their header is authenticated). Decrypt them with your current version *before* upgrading, then re-encrypt with v2.0.0. Password-only volumes open normally.
- **Coming from Picocrypt:** ZeeCrypt can't open volumes made by Picocrypt or by ZeeCrypt versions before 1.50. Decrypt them with the tool that created them, then re-encrypt with ZeeCrypt.
- See the [Changelog](Changelog.md) for everything that changed in each release.

# Comparison
Here's how ZeeCrypt compares to other popular encryption tools.

|                | ZeeCrypt       | VeraCrypt      | 7-Zip GUI      | BitLocker      | Cryptomator    |
| -------------- | -------------- | -------------- | -------------- | -------------- | -------------- |
| Free           |✅ Yes         |✅ Yes          |✅ Yes         |✅ Bundled      |✅ Yes         |
| Open Source    |✅ GPLv3       |✅ Multi        |✅ LGPL        |❌ No           |✅ GPLv3       |
| Cross-Platform |❌ Windows only |✅ Yes         |❌ No          |❌ No           |✅ Yes         |
| Size           |✅ 4.5 MiB     |❌ 20 MiB       |✅ 2 MiB       |✅ N/A          |❌ 50 MiB      |
| Portable       |✅ Yes         |✅ Yes          |❌ No          |✅ Yes          |❌ No          |
| Permissions    |✅ None        |❌ Admin        |❌ Admin       |❌ Admin        |❌ Admin       |
| Ease-Of-Use    |✅ Easy        |❌ Hard         |✅ Easy        |✅ Easy         |🟧 Medium      |
| Cipher         |✅ XChaCha20   |✅ AES-256      |✅ AES-256     |🟧 AES-128      |✅ AES-256     |
| Key Derivation |✅ Argon2      |🟧 PBKDF2       |❌ SHA-256     |❓ Unknown      |✅ Scrypt      |
| Data Integrity |✅ Always      |❌ No           |❌ No          |❓ Unknown      |✅ Always      |
| Deniability    |✅ Supported   |✅ Supported    |❌ No          |❌ No           |❌ No          |
| Reed-Solomon   |✅ Yes         |❌ No           |❌ No          |❌ No           |❌ No          |
| Compression    |✅ Yes         |❌ No           |✅ Yes         |✅ Yes          |❌ No          |
| Public Keys    |✅ Post-quantum |❌ No          |❌ No          |❌ No           |❌ No          |
| Hardware Keys  |✅ FIDO2       |🟧 Tokens       |❌ No          |✅ TPM          |❌ No          |
| Signatures     |✅ Yes         |❌ No           |❌ No          |❌ No           |❌ No          |
| Telemetry      |✅ None        |✅ None         |✅ None        |❓ Unknown      |✅ None        |

Keep in mind that while ZeeCrypt does most things better than other tools, it's not a one-size-fits-all and doesn't try to be. There are use cases such as full-disk encryption where VeraCrypt and BitLocker would be a better (and the only) choice. So while ZeeCrypt is a great choice for the majority of people doing file encryption on Windows, you should still do your own research and use what's best for you.

# Features
ZeeCrypt is a very simple tool and most users will intuitively understand how to use it in a few seconds. On a basic level, simply dropping your files, entering a password, and hitting Encrypt is all that's needed to encrypt your files. Dropping the output back into ZeeCrypt, entering the password, and hitting Decrypt is all that's needed to decrypt those files. Pretty simple, right?

While being simple, ZeeCrypt also strives to be powerful in the hands of knowledgeable and advanced users. Thus, there are some additional options that you may use to suit your needs. Read through their descriptions carefully as some of them can be complex to use correctly.
<ul>
	<li><strong>Password generator</strong>: ZeeCrypt provides a secure password generator that you can use to create cryptographically secure passwords. You can customize the password length, as well as the types of characters to include.</li>
	<li><strong>Comments</strong>: Use this to store <strong>non-sensitive</strong> text along with the volume (<strong>it won't be encrypted</strong> and simply can't be by design). For example, you can put a description of the file you're encrypting before sending it to someone. When the person you sent it to drops the volume into ZeeCrypt, your description will be shown to that person. Or, if you're backing up personal files, you can give a description of the volume's contents so you can quickly remind yourself without having to fully decrypt. Comments aren't encrypted, so anyone can read them. In volumes made with v3.0.0 or later they're authenticated: if someone changes them, decryption fails (though the changed text is shown until you try). In older volumes they could be changed without detection. <strong>Thus, it should only be used for non-sensitive, informational purposes in trusted environments.</strong></li>
	<li><strong>Keyfiles</strong>: ZeeCrypt supports the use of keyfiles as an additional form of authentication (or the only form of authentication). Any file can be used as a keyfile, and a secure keyfile generator is provided for convenience. Not only can you use multiple keyfiles, but you can also require the correct order of keyfiles to be present for a successful decryption to occur. A particularly good use case of multiple keyfiles is creating a shared volume, where each person holds a keyfile, and all of them (and their keyfiles) must be present to decrypt the shared volume. By checking the "Require correct order" box and dropping your keyfile in last, you can also ensure that you'll always be the one clicking the Decrypt button. <strong>Use the keyfile generator whenever possible for the best security.</strong></li>
	<li><strong>Paranoid mode</strong>: Using this mode will encrypt your data with both XChaCha20 and Serpent in a cascade fashion, and use HMAC-SHA3 to authenticate data instead of BLAKE2b. Argon2 parameters will be increased significantly as well. This is recommended for protecting top-secret files and provides the highest level of practical security attainable. For a hacker to break into your encrypted data, both the XChaCha20 cipher and the Serpent cipher must be broken, assuming you've chosen a good password. It's safe to say that in this mode, your files are impossible to crack. Keep in mind, however, that this mode is slower and isn't really necessary unless you're a government agent with classified data or a whistleblower under threat.</li>
	<li><strong>Reed-Solomon</strong>: This feature is very useful if you are planning to archive important data on a cloud provider or external medium for a long time. If checked, ZeeCrypt will use the Reed-Solomon error correction code to add 8 extra bytes for every 128 bytes of data to prevent file corruption. This means that up to ~3% of your file can corrupt and ZeeCrypt will still be able to correct the errors and decrypt your files with no corruption. Of course, if your file corrupts very badly (e.g., you dropped your hard drive), ZeeCrypt won't be able to fully recover your files, but it will try its best to recover what it can. Note that this option will slow down encryption and decryption speeds significantly.</li>
	<li><strong>Force decrypt</strong>: ZeeCrypt automatically checks for file integrity upon decryption. If the file has been modified or is corrupted, ZeeCrypt will automatically delete the output for the user's safety. If you would like to override these safeguards, check this option. Also, if this option is checked and the Reed-Solomon feature was used on the encrypted volume, ZeeCrypt will attempt to recover as much of the file as possible during decryption.</li>
	<li><strong>Split into chunks</strong>: Don't feel like dealing with gargantuan files? No worries! With ZeeCrypt, you can choose to split your output file into custom-sized chunks, so large files can become more manageable and easier to upload to cloud providers. Simply choose a unit (KiB, MiB, GiB, or TiB) and enter your desired chunk size for that unit. To decrypt the chunks, simply drag one of them into ZeeCrypt and the chunks will be automatically recombined during decryption.</li>
	<li><strong>Compression</strong>: By default, ZeeCrypt merges multiple files into a zip file with no compression, which is fastest and opens anywhere. To compress, choose Fast, Balanced or Maximum (this works for a single file too): the files go into a <code>.tar.zst</code> archive (zstd compression, several times faster than zip's Deflate at a better ratio), which Windows 11 Explorer and 7-Zip can open. Auto unzip extracts both kinds after decryption. Compressing before encrypting can reveal a little about the contents through the output size; that only matters if an attacker can influence the data and watch many re-encryptions of it, which isn't how ZeeCrypt is normally used.</li>
	<li><strong>Public keys</strong>: Instead of sharing a password, encrypt to people's public keys. Click "Edit" next to "Public keys" to create your identity (a file protected by your password: back it up!), copy your public key to share it, and add contacts by copying their public key. When encrypting, tick who should be able to open the volume; a volume can have a password too. When decrypting, an open identity is tried automatically. Public keys use X25519 combined with ML-KEM-768, so they're also designed to resist quantum computers (see the [quantum FAQ](#quantum-details) for how Anthropic's lattice announcement affects this, and why a shared secret or upgraded keys are the stronger choice). They can't be combined with deniability. <em>Experimental:</em> "Upgrade keys" adds ML-KEM-1024, FrodoKEM-640 and SLH-DSA keys (your old keys keep working); upgraded public keys are about 20 KB, so they're shared with "Save .pub" and added with "Add from a .pub file". For a contact you can also generate a <em>shared secret</em>, hand it over in person or on a USB stick (never with the volumes), and it's mixed into every volume between you automatically; losing it makes those volumes unreadable, and your identity file backup includes it. "Re-wrap a volume" gives an existing volume new recipients without re-encrypting it; it doesn't protect copies someone already holds.</li>
	<li><strong>Signing</strong>: With your identity open, tick "Sign as you" to prove to recipients that the volume came from you and wasn't changed. When decrypting a signed volume, ZeeCrypt shows "signed by" and the contact's name, or the fingerprint of an unknown signer; compare a fingerprint with the sender over another channel before trusting it. Only people who can open the volume can see who signed it. Upgraded identities sign with Ed25519 and SLH-DSA together (experimental): the volume counts as signed only if both verify, a signer's name is never shown when one fails, and signatures from older versions are labelled "legacy signature".</li>
	<li><strong>Security keys</strong>: Tick "Also require a security key" in the Public keys dialog to need a FIDO2 key (YubiKey, SoloKey, Titan, ...) as well as the password; you'll touch it when encrypting and decrypting. Needs Windows 11 22H2 or later and a key with a PIN. If you lose the key, the password alone can't open the volume, so also encrypt to your own public key as a backup.</li>
	<li><strong>Deniability</strong>: ZeeCrypt volumes typically follow an easily recognizable header format. However, if you want to hide the fact that you are encrypting your files, enabling this option will provide you with plausible deniability. The output volume will be indistinguishable from a stream of random bytes, and no one can prove it is a volume without the correct password. This can be useful in an authoritarian country where the only way to transport your files safely is if they don't "exist" in the first place. Keep in mind that this mode slows down encryption and decryption speeds, requires you to manually rename the volume afterward, renders comments useless, requires a password (keyfiles alone aren't enough), and also voids the extra security precautions of the paranoid mode, so you should only use it if absolutely necessary. <strong>If you've never heard of plausible deniability, this feature is not for you.</strong></li>
	<li><strong>Recursively</strong>: If you want to encrypt and/or decrypt a large set of files individually, this option will tell ZeeCrypt to go through every recursive file that you drop in and encrypt/decrypt it separately. This is useful, for example, if you are encrypting thousands of large documents and want to be able to decrypt any one of them in particular without having to download and decrypt the entire set of documents. Files whose output already exists are skipped rather than overwritten, and a summary at the end shows how many were skipped or failed. <strong>Keep in mind that this is a very complex feature that should only be used if you know what you are doing.</strong></li>
	<li><strong>Explorer integration</strong>: If you installed ZeeCrypt with the MSI installer, right-clicking shows "Open with ZeeCrypt" (detects whether to encrypt or decrypt), "Encrypt with ZeeCrypt" on files and folders, and "Decrypt with ZeeCrypt" on volumes. On Windows 11 they are under "Show more options". ZeeCrypt runs as a single window: selecting several items opens them together, and anything opened while ZeeCrypt is already running goes to the existing window (unless it is busy). From the command line, <code>ZeeCrypt.exe --encrypt -- &lt;paths&gt;</code> and <code>--decrypt</code> do the same.</li>
	<li><strong>Update checker</strong>: Click the version number at the bottom-right of the window to check for a new release. Nothing happens automatically - checking only happens when you click, and if an update is found, you'll see the release notes with an "Update Now" button rather than anything downloading or installing on its own. The downloaded update is verified against its published checksum and, from v3.1.0 on, an Ed25519 signature made with the project's release key (built into the app) and, from the first release that embeds the project's SLH-DSA key (not yet), an SLH-DSA signature too (both must verify), before it replaces the running executable. A signature also covers the version number, so an old release can't be passed off as a new one. Copies installed with the MSI (in Program Files) aren't replaced in place; update them by running the new installer.</li>
</ul>

# Security
For more information on how ZeeCrypt handles cryptography, see <a href="Internals.md">Internals</a> for the technical details. ZeeCrypt is a fork of [Picocrypt](https://github.com/Picocrypt/Picocrypt), which was [independently audited](https://www.radicallyopensecurity.com/) before this fork's changes were made; ZeeCrypt itself has not yet been separately audited, so treat its Windows-only changes accordingly.

<strong>ZeeCrypt operates under the assumption that the host machine it is running on is safe and trusted. If that is not the case, no piece of software will be secure, and you will have much bigger problems to worry about. As such, ZeeCrypt is designed for the offline security of volumes and does not attempt to protect against side-channel analysis.</strong>

PCC-004 (decrypt-then-verify), the last open finding from the original Picocrypt audit, is fixed in the v3 volume format (v3.0.0): each chunk of data is authenticated before it's decrypted. Volumes made with earlier versions still use the old check, which happens after decryption but before the output is saved; see [Internals](Internals.md#decrypt-then-verify-v2-volumes-only).

ZeeCrypt makes no network requests on its own. The only exception is the update checker (bottom-right of the window), which only runs when you click it — it queries the GitHub Releases API and, if you choose to install an update, verifies its SHA-256 checksum and, for v3.1.0 and later releases, the release signature before replacing the running executable. Nothing is ever downloaded or applied without you explicitly clicking to do so.

# FAQ
**Does the "Delete files" feature shred files?**

No, it doesn't shred any files and just deletes them as your file manager would. On modern storage mediums like SSDs, there is no such thing as shredding a file since wear leveling makes it impossible to overwrite a particular sector. Thus, to prevent giving users a false sense of security, ZeeCrypt doesn't include any shredding features at all.

<a id="quantum-details"></a>

**Is ZeeCrypt quantum-secure?**

Mostly, with the caveats below. For a plain-language summary, see the box at the [top of this page](#readme).

**Anthropic's lattice announcement.** Around 1 December 2026 [Anthropic published research](https://www.malwarebytes.com/blog/ai/2026/12/can-ai-break-post-quantum-encryption-heres-what-anthropic-found) in which an unreleased Claude model found a new *quantum* algorithm against structured lattices, the maths behind ML-KEM (key exchange) and ML-DSA (signatures). As reported, it needs a quantum computer far beyond anything that exists, is much slower than known attacks at real-world sizes, and Anthropic says it has no practical effect today; it does, however, lower long-term confidence in structured lattices. What that means here:

- **ML-KEM is affected in principle; ML-DSA isn't used.** ZeeCrypt's v3.0.0 public-key suite (X25519 + ML-KEM-768) has only one quantum-resistant part, and it is the structured-lattice one. If that part fell to a quantum attacker, X25519 would fall too, and nothing would be left.
- **Upgraded keys add a different kind of lock.** FrodoKEM is built on *unstructured* lattices, which the same coverage says were not weakened. SLH-DSA signatures are hash-based, not lattice-based. The coverage doesn't discuss FrodoKEM or SLH-DSA by name, so this is our reading, not Anthropic's statement.
- **A shared secret or a password doesn't depend on any of this.** For secrets that must stay private for decades, use a password, keyfile or per-contact shared secret in addition to (or instead of) public keys.
- **Copy now, decrypt later is the real risk.** Anyone holding a copy of a volume made with the old suite could attack it if a practical quantum attack ever appears. Re-wrap helps only for copies nobody else has.

- **Password and keyfile volumes** only use symmetric cryptography (XChaCha20, Serpent, Argon2, BLAKE2b, SHA-3), which is considered resistant to quantum computers at 256-bit strength. A quantum attacker still has to guess your password, so for secrets that must last decades, use a generated password (the generator's default is 32 characters) or a keyfile.
- **Public-key volumes** depend on post-quantum key exchange against a quantum attacker. There are four suites, and the sender automatically uses the strongest one the recipient's key supports: X25519 + ML-KEM-768 (the v3.0.0 suite); the same with a pre-shared secret; X25519 + ML-KEM-1024 + FrodoKEM-640, so an attacker must break three unrelated assumptions (experimental, for upgraded keys); and that with a pre-shared secret. All secrets feed one hash-everything key derivation, so a volume stays safe as long as any one component holds.
- **A pre-shared secret** (generated per contact, handed over in person or on a USB stick) keeps public-key volumes secret even if every public-key algorithm fails. For very long-lived secrets, use a password, a keyfile or a pre-shared secret.
- **Sender signatures** use Ed25519 and, for upgraded identities, SLH-DSA (FIPS 205, hash-based) together; both must verify. A legacy Ed25519-only signature could be forged by a large quantum computer. That would fake a "signed by", not read or change your encrypted data. Updates are checked against Ed25519 (since v3.1.0) and, once the SLH-DSA release key is embedded (not yet), SLH-DSA signatures.
- **Re-wrap** moves a volume to newer suites without re-encrypting it, but can't protect copies of the old volume that someone already holds.

The upgraded keys, shared secrets, hybrid signatures and re-wrap are **experimental and have not been audited or externally reviewed**. FrodoKEM-640 is security category 1. See [Internals.md](Internals.md) and [docs/plans/pq-hardening-design.md](docs/plans/pq-hardening-design.md).

# License
This project is licensed under **GPL-3.0-only**, as a fork of [Picocrypt](https://github.com/Picocrypt/Picocrypt) (also GPL-3.0-only).

PGP Signed & Verified
