package main

// The v3 core of work(): encrypts inputFile, or decrypts a v3 volume, into
// outputFile (through outputFile + ".incomplete"). Everything around it
// (zipping, recombining split chunks, deniability, splitting, deleting
// inputs, auto-unzip) stays in work().

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ZeeCrypt/fido2"
	"ZeeCrypt/volume"

	"github.com/Picocrypt/giu"
)

// legacyFormat makes encryption write the v2 format (header version v1.52)
// instead of v3. Only tests set it, to keep exercising the v2 reader with
// freshly made volumes.
var legacyFormat bool

// isV3Volume reports whether 'path' starts with a v3 version field
func isV3Volume(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	first := make([]byte, 15)
	if _, err := io.ReadFull(f, first); err != nil {
		return false
	}
	return volume.IsV3(first)
}

// v3Identities builds the identities to try on a v3 volume from what the
// user entered. 'keyfileKey' is nil without keyfiles. The open identity goes
// first: trying it is instant, while a password costs an Argon2 run.
func v3Identities(keyfileKey []byte) []volume.Identity {
	if volumeIsCNSA {
		return cnsaIdentities(keyfileKey)
	}
	var ids []volume.Identity
	if identity != nil {
		ids = append(ids, identity.Opener())
	}
	if password != "" || keyfileKey != nil || len(ids) == 0 {
		ids = append(ids, volume.Password{Password: []byte(password), KeyfileKey: keyfileKey})
	}
	// Last, since it asks for a touch: only for volumes that have the stanza
	if volumeHasFIDO2 {
		ids = append(ids, volume.FIDO2Password{Password: []byte(password), KeyfileKey: keyfileKey, Device: securityKey()})
	}
	return ids
}

// testSecurityKey replaces the real security key in tests
var testSecurityKey volume.FIDO2Device

// testBackupKey is the second physical key in tests (the real one is the
// same Windows device: the person just plugs in a different key)
var testBackupKey volume.FIDO2Device

// securityKeyFor is the device for the i-th key of a new volume (0 = main)
func securityKeyFor(i int) volume.FIDO2Device {
	if i == 1 && testBackupKey != nil {
		return testBackupKey
	}
	return securityKey()
}

func securityKey() volume.FIDO2Device {
	if testSecurityKey != nil {
		return testSecurityKey
	}
	return fido2.Device{HWND: mainWindowHandle()}
}

// securityKeyRecipients is one security-key stanza per key: the main key, and
// a backup key if wanted. Both wrap the same file key, so either one (with
// the password) opens the volume. The credentials registered so far are
// shared, so the backup can't be the same physical key by mistake.
func securityKeyRecipients(keyfileKey []byte, backup bool) []volume.Recipient {
	keys := 1
	if backup {
		keys = 2
	}
	var registered [][]byte
	var rs []volume.Recipient
	for i := 0; i < keys; i++ {
		i := i
		rs = append(rs, volume.FIDO2Password{
			Password:   []byte(password),
			KeyfileKey: keyfileKey,
			Device:     securityKeyFor(i),
			Registered: &registered,
			Notify:     func(stage string) { securityKeyPrompt(i, keys, stage) },
		})
	}
	return rs
}

// securityKeyPrompt says what to do at the security key, in the progress
// window. Each key is asked twice (create its credential, then its secret).
func securityKeyPrompt(key, keys int, stage string) {
	popupStatus = securityKeyPromptText(key, keys, stage)
	giu.Update()
}

// securityKeyPromptText is the instruction for one touch of the i-th of
// 'keys' security keys
func securityKeyPromptText(key, keys int, stage string) string {
	var text string
	who := "your security key"
	if keys == 2 {
		who = "your main security key"
		if key == 1 {
			who = "your BACKUP security key"
		}
	}
	switch {
	case stage == volume.FIDO2StageRegister && key == 1:
		text = "Unplug the first key and plug in " + who + ", then enter its PIN and touch it (1 of 2)..."
	case stage == volume.FIDO2StageRegister:
		text = "Enter the PIN and touch " + who + " (1 of 2)..."
	default:
		text = "Touch " + who + " again (2 of 2)..."
	}
	return text
}

// v3Recipients is who a new volume is encrypted for: the password (with
// keyfiles, and the security key if chosen) if one was entered, and the
// chosen public keys
func v3Recipients(keyfileKey []byte) []volume.Recipient {
	if cnsaMode {
		return cnsaRecipients(keyfileKey)
	}
	var rs []volume.Recipient
	if useSecurityKey {
		rs = append(rs, securityKeyRecipients(keyfileKey, backupSecurityKey)...)
	} else if password != "" || keyfileKey != nil {
		rs = append(rs, volume.Password{Password: []byte(password), KeyfileKey: keyfileKey})
	}
	return append(rs, chosenRecipients()...)
}

// workV3 returns false if it failed; mainStatus then says why and all
// temporary files are gone
func workV3(wrapInput func(io.Reader) io.Reader) bool {
	stat, err := os.Stat(inputFile)
	if err != nil {
		removeTempInput()
		resetUI()
		accessDenied("Read")
		return false
	}
	total := stat.Size()

	fin, err := os.Open(inputFile)
	if err != nil {
		removeTempInput()
		resetUI()
		accessDenied("Read")
		return false
	}

	if mode == "encrypt" && split {
		if _, err := os.Stat(outputFile); err == nil {
			fin.Close()
			removeTempInput()
			mainStatus = "Please remove " + filepath.Base(outputFile)
			mainStatusColor = RED
			return false
		}
	}

	// A deniable volume only reveals its flags once unwrapped
	if mode == "decrypt" {
		if h, err := volume.ReadHeader(fin, true); err == nil {
			keyfile, keyfileOrdered = h.Flags.Keyfiles, h.Flags.KeyfilesOrdered
			volumeHasRecipients, volumeHasPassword, volumeHasFIDO2, volumeFIDO2Keys = false, false, false, 0
			volumeIsCNSA = h.Flags.CNSA
			for _, s := range h.Stanzas {
				volumeHasRecipients = volumeHasRecipients || isRecipientStanza(s.Type)
				volumeHasPassword = volumeHasPassword || s.Type == volume.StanzaPassword || s.Type == volume.StanzaCNSAPass
				if s.Type == volume.StanzaFIDO2 {
					volumeHasFIDO2 = true
					volumeFIDO2Keys++
				}
			}
		}
		if _, err := fin.Seek(0, io.SeekStart); err != nil {
			fin.Close()
			removeTempInput()
			accessDenied("Read")
			return false
		}
		if volumeHasRecipients && !volumeHasPassword && !volumeHasFIDO2 && identity == nil {
			broken(fin, nil, "This volume is encrypted to a public key: open your identity first", true)
			return false
		}
		if keyfile && len(keyfiles) == 0 && !(identity != nil && volumeHasRecipients) {
			broken(fin, nil, "This volume requires keyfiles, please select them", true)
			return false
		}
	}

	// Keyfiles
	var keyfileKey []byte
	if len(keyfiles) > 0 {
		popupStatus = "Reading keyfiles..."
		giu.Update()
		key, duplicate, err := hashKeyfiles(keyfiles, keyfileOrdered)
		if err != nil {
			fin.Close()
			removeTempInput()
			accessDenied("Keyfile read")
			return false
		}
		// Unordered keyfiles are XORed together, so identical contents
		// cancel out: refuse them when encrypting
		if mode == "encrypt" && (duplicate || bytes.Equal(key, make([]byte, 32))) {
			fin.Close()
			removeTempInput()
			mainStatus = "Duplicate keyfiles detected"
			mainStatusColor = RED
			return false
		}
		keyfileKey = key
	}

	fout, err := os.Create(outputFile + ".incomplete")
	if err != nil {
		fin.Close()
		removeTempInput()
		accessDenied("Write")
		return false
	}

	startTime := time.Now()
	cancelled := func() bool { return !working }
	reportProgress := func(verb string) func(int64) {
		return func(done int64) {
			progress, speed, eta = statify(done, total, startTime)
			progressInfo = fmt.Sprintf("%.2f%%", progress*100)
			popupStatus = fmt.Sprintf("%s at %.2f MiB/s (ETA: %s)", verb, speed, eta)
			giu.Update()
		}
	}

	if mode == "encrypt" {
		popupStatus = "Deriving key..."
		if useSecurityKey {
			popupStatus = "Get your security key ready: it asks for its PIN and a touch twice..."
			if backupSecurityKey {
				popupStatus = "Get your main and your backup security keys ready: each asks for its PIN and a touch twice..."
			}
		}
		giu.Update()
		flags := volume.Flags{
			Paranoid:        paranoid,
			Keyfiles:        keyfileKey != nil,
			KeyfilesOrdered: keyfileKey != nil && keyfileOrdered,
			ReedSolomon:     reedsolo,
			CNSA:            cnsaMode,
		}
		var signer *volume.Signer
		if signVolumes && identity != nil {
			if cnsaMode {
				signer = identity.CNSASigner()
			} else {
				signer = identity.Signer()
			}
		}
		err = volume.Encrypt(fout, wrapInput(fin), v3Recipients(keyfileKey), volume.EncryptOptions{
			Comments:  comments,
			Flags:     flags,
			Signer:    signer,
			Progress:  reportProgress("Encrypting"),
			Cancelled: cancelled,
		})
		if err != nil {
			fail := v3Fail(fin, fout)
			switch {
			case errors.Is(err, volume.ErrCancelled):
				cancel(nil, nil)
			case errors.Is(err, volume.ErrCommentsTooLong):
				mainStatus = "Comment exceeds the maximum length of 99,999 characters"
				mainStatusColor = RED
			default:
				v3OtherError(err)
			}
			fail()
			return false
		}
	} else {
		popupStatus = "Deriving key..."
		if volumeHasFIDO2 {
			popupStatus = "Touch your security key..."
		}
		giu.Update()
		var trusted []volume.TrustedSigner
		if identity != nil {
			trusted = identity.TrustedSigners()
		}
		res, err := volume.Decrypt(fout, wrapInput(fin), v3Identities(keyfileKey), volume.DecryptOptions{
			Force:          keep,
			TrustedSigners: trusted,
			Progress:       reportProgress("Decrypting"),
			Cancelled:      cancelled,
		})
		lastSignature = res.Signature
		if err != nil {
			fail := v3Fail(fin, fout)
			switch {
			case errors.Is(err, volume.ErrCancelled):
				cancel(nil, nil)
			case errors.Is(err, volume.ErrIncorrect):
				if volumeHasRecipients && !volumeHasPassword {
					mainStatus = "Your identity can't open this volume"
				} else if volumeHasRecipients && password == "" {
					mainStatus = "Your identity can't open this volume; try its password"
				} else if keyfile || keyfileKey != nil {
					mainStatus = "The password or keyfiles are incorrect, or the file has been tampered with"
				} else {
					mainStatus = "The provided password is incorrect, or the file has been tampered with"
				}
				mainStatusColor = RED
			case errors.Is(err, volume.ErrHeaderModified):
				mainStatus = "The volume header has been modified"
				mainStatusColor = RED
			case errors.Is(err, volume.ErrDamaged):
				mainStatus = "The input file is damaged or modified"
				mainStatusColor = RED
			case errors.Is(err, volume.ErrHeaderDamaged):
				mainStatus = "The volume header is damaged"
				mainStatusColor = RED
			case errors.Is(err, volume.ErrTooShort):
				mainStatus = "The file is too short to be a volume"
				mainStatusColor = RED
			case errors.Is(err, volume.ErrNoMatchingKey):
				mainStatus = "The security key did not respond, was cancelled, or is not the right key"
				mainStatusColor = RED
			default:
				v3OtherError(err)
			}
			fail()
			return false
		}
		if res.Damaged {
			kept = true
		}
	}

	fin.Close()
	if err := fout.Close(); err != nil {
		insufficientSpace(nil, nil)
		removeTempInput()
		os.Remove(fout.Name())
		return false
	}
	if err := os.Rename(outputFile+".incomplete", outputFile); err != nil {
		// Usually the file being replaced is open in another program
		os.Remove(outputFile + ".incomplete")
		removeTempInput()
		mainStatus = "Couldn't save " + filepath.Base(outputFile) + " (is it open in another program?)"
		mainStatusColor = RED
		return false
	}
	return true
}

// v3OtherError reports an error that isn't about the volume itself: a file
// write (usually a full disk), or the security key (cancelled, unsupported)
func v3OtherError(err error) {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		insufficientSpace(nil, nil)
		return
	}
	msg := err.Error()
	mainStatus = strings.ToUpper(msg[:1]) + msg[1:]
	mainStatusColor = RED
}

// v3Fail returns the cleanup for a failed v3 operation: close both files,
// delete the partial output and any temporary input. mainStatus is set by
// the caller.
func v3Fail(fin, fout *os.File) func() {
	return func() {
		fin.Close()
		fout.Close()
		os.Remove(fout.Name())
		removeTempInput()
	}
}
