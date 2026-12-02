package main

// Shared secrets and re-wrapping, in the "Public keys" dialog.
//
// A shared secret is 32 random bytes ZeeCrypt generates for one contact. You
// hand it over in person or on a USB stick (never with the volumes); both
// sides then mix it into every public-key volume between them, so those
// volumes stay secret even if every public-key algorithm fails. It lives in
// the password-protected identity file.
//
// Re-wrapping moves an existing volume to new recipients without
// re-encrypting its data (see volume.Rewrap).

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"ZeeCrypt/keys"
	"ZeeCrypt/volume"

	"github.com/Picocrypt/dialog"
	"github.com/Picocrypt/giu"
)

// contactTooltip is what hovering a contact shows
func contactTooltip(c keys.Contact) string {
	s := c.Key.Fingerprint() + "\nKey: " + c.Key.Kind()
	if !c.Key.Upgraded() {
		s += " (ask them to share their upgraded .pub file to use the stronger suite)"
	}
	if c.PSK != nil {
		s += "\nA shared secret is in use for this contact"
	}
	return s
}

// writePSKFile saves a shared secret for handing to a contact. It's a
// secret, so only the current user can read it.
func writePSKFile(path string, psk []byte) error {
	return os.WriteFile(path, []byte(keys.PSKFileContent(psk)), 0600)
}

// readPSKFile reads a shared secret saved by writePSKFile
func readPSKFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return nil, err
	}
	return keys.ParsePSK(string(b))
}

func selectedPSKContact() (int, bool) {
	if identity == nil || len(identity.Contacts) == 0 {
		return 0, false
	}
	if pskContact < 0 || int(pskContact) >= len(identity.Contacts) {
		pskContact = 0
	}
	return int(pskContact), true
}

func generatePSK() {
	i, ok := selectedPSKContact()
	if !ok || identity.Contacts[i].PSK != nil {
		return
	}
	if err := identity.SetPSK(i, keys.NewPSK()); err != nil {
		setKeysStatus(err.Error(), RED)
		return
	}
	saveIdentity()
}

func exportPSK() {
	i, ok := selectedPSKContact()
	if !ok || identity.Contacts[i].PSK == nil {
		return
	}
	f := dialog.File().Title("Save the shared secret to give to " + identity.Contacts[i].Name)
	f.SetStartDir(startDir())
	f.SetInitFilename(identity.Contacts[i].Name + ".zeesecret")
	path, err := raised(f.Save)
	if path == "" || err != nil {
		return
	}
	if err := writePSKFile(path, identity.Contacts[i].PSK); err != nil {
		setKeysStatus("Couldn't save the shared secret", RED)
		return
	}
	setKeysStatus("Saved. Hand it over in person or on a USB stick, then delete the file.", GREEN)
}

func importPSK() {
	i, ok := selectedPSKContact()
	if !ok || identity.Contacts[i].PSK != nil {
		return
	}
	f := dialog.File().Title("Choose the shared secret from " + identity.Contacts[i].Name)
	f.SetStartDir(startDir())
	path, err := raised(f.Load)
	if path == "" || err != nil {
		return
	}
	psk, err := readPSKFile(path)
	if err != nil {
		setKeysStatus("Not a ZeeCrypt shared secret", RED)
		return
	}
	if err := identity.SetPSK(i, psk); err != nil {
		setKeysStatus(err.Error(), RED)
		return
	}
	saveIdentity()
}

func removePSK() {
	i, ok := selectedPSKContact()
	if !ok || identity.Contacts[i].PSK == nil {
		return
	}
	if !pskConfirmRemove {
		pskConfirmRemove = true
		return
	}
	pskConfirmRemove = false
	identity.SetPSK(i, nil)
	saveIdentity()
}


// ---------- Re-wrap ----------

var splitChunkName = regexp.MustCompile(`(?i)\.(zee|pcv)\.\d+$`)

var errNotRewrappable = errors.New("Not a re-wrappable volume (deniable volumes, volumes from before v3 and split chunks can't be re-wrapped)")

// rewrapFile re-wraps the volume at inPath for 'recips', writing outPath via
// a temporary file so the original is never modified and a failed run leaves
// nothing behind
func rewrapFile(inPath, outPath string, ids []volume.Identity, recips []volume.Recipient) (volume.RewrapResult, error) {
	var res volume.RewrapResult
	if splitChunkName.MatchString(inPath) {
		return res, errors.New("Recombine the split volume first")
	}
	in, err := os.Open(inPath)
	if err != nil {
		return res, err
	}
	defer in.Close()
	if st, err := os.Stat(outPath); err == nil {
		if inSt, err := in.Stat(); err == nil && os.SameFile(st, inSt) {
			return res, errors.New("Choose a different file name: the original is never overwritten")
		}
	}
	if _, err := volume.ReadHeader(in, false); err != nil {
		if errors.Is(err, volume.ErrNotV3) || errors.Is(err, volume.ErrTooShort) {
			return res, errNotRewrappable
		}
		return res, err
	}
	if _, err := in.Seek(0, io.SeekStart); err != nil {
		return res, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(outPath), ".zeecrypt-rewrap-*")
	if err != nil {
		return res, err
	}
	res, err = volume.Rewrap(tmp, in, ids, recips, volume.RewrapOptions{})
	if errC := tmp.Close(); err == nil {
		err = errC
	}
	if err != nil {
		os.Remove(tmp.Name())
		return res, err
	}
	if err := os.Rename(tmp.Name(), outPath); err != nil {
		os.Remove(tmp.Name())
		return res, err
	}
	return res, nil
}

func startRewrap() {
	recips := chosenRecipients()
	if len(recips) == 0 {
		setKeysStatus("Tick who it should be encrypted to (in Encrypt mode) first", RED)
		return
	}
	f := dialog.File().Title("Choose the volume to re-wrap")
	f.SetStartDir(startDir())
	in, err := raised(f.Load)
	if in == "" || err != nil {
		return
	}
	g := dialog.File().Title("Save the re-wrapped volume as")
	g.SetStartDir(filepath.Dir(in))
	g.SetInitFilename(strings.TrimSuffix(filepath.Base(in), filepath.Ext(in)) + ".rewrapped.zee")
	out, err := raised(g.Save)
	if out == "" || err != nil {
		return
	}
	var ids []volume.Identity
	if identity != nil {
		ids = append(ids, identity.Opener())
	}
	if password != "" {
		ids = append(ids, volume.Password{Password: []byte(password)})
	}
	keysBusy = true
	setKeysStatus("Re-wrapping...", NEUTRAL)
	go func() {
		defer func() { keysBusy = false; giu.Update() }()
		res, err := rewrapFile(in, out, ids, recips)
		switch {
		case errors.Is(err, volume.ErrIncorrect):
			setKeysStatus("Your identity (or the main window's password) can't open that volume", RED)
		case err != nil:
			msg := err.Error()
			setKeysStatus(strings.ToUpper(msg[:1])+msg[1:], RED)
		case res.SignatureDropped:
			setKeysStatus("Re-wrapped. Its signature was removed: it can't survive new recipients.", YELLOW)
		default:
			setKeysStatus("Re-wrapped", GREEN)
		}
	}()
}


// startAddBackupKey gives a file that was locked with one security key a
// second (backup) key, without locking it again: the file is opened with its
// current key and password, and re-wrapped to a main and a backup key (and
// any people ticked in the main window). The original is never changed.
func startAddBackupKey() {
	if password == "" {
		setKeysStatus("Type the file's password in the main window first", RED)
		return
	}
	f := dialog.File().Title("Choose the file to give a backup security key")
	f.SetStartDir(startDir())
	in, err := raised(f.Load)
	if in == "" || err != nil {
		return
	}
	g := dialog.File().Title("Save the file with its backup key as")
	g.SetStartDir(filepath.Dir(in))
	g.SetInitFilename(strings.TrimSuffix(filepath.Base(in), filepath.Ext(in)) + ".backup.zee")
	out, err := raised(g.Save)
	if out == "" || err != nil {
		return
	}

	ids := []volume.Identity{volume.FIDO2Password{Password: []byte(password), Device: securityKeyFor(0)}}
	var registered [][]byte
	var recips []volume.Recipient
	for i := 0; i < 2; i++ {
		i := i
		recips = append(recips, volume.FIDO2Password{
			Password:   []byte(password),
			Device:     securityKeyFor(i),
			Registered: &registered,
			Notify:     func(stage string) { setKeysStatus(securityKeyPromptText(i, 2, stage), NEUTRAL) },
		})
	}
	recips = append(recips, chosenRecipients()...)

	keysBusy = true
	setKeysStatus("Touch the file's current key to open it...", NEUTRAL)
	go func() {
		defer func() { keysBusy = false; giu.Update() }()
		res, err := rewrapFile(in, out, ids, recips)
		switch {
		case errors.Is(err, volume.ErrSameKey):
			setKeysStatus("That is the same security key: plug in a different one for the backup. Nothing was saved.", RED)
		case errors.Is(err, volume.ErrNoMatchingKey):
			setKeysStatus("The security key did not respond, was cancelled, or is not the file's key. Nothing was saved.", RED)
		case errors.Is(err, volume.ErrIncorrect):
			setKeysStatus("That password and security key do not open the file", RED)
		case err != nil:
			msg := err.Error()
			setKeysStatus(strings.ToUpper(msg[:1])+msg[1:], RED)
		case res.SignatureDropped:
			setKeysStatus("Done. The new file opens with either key. Its signature was removed.", YELLOW)
		default:
			setKeysStatus("Done. The new file opens with either key.", GREEN)
		}
	}()
}
