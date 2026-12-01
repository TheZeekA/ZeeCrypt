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
	path, err := f.Save()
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
	path, err := f.Load()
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

func sharedSecretSection() {
	i, ok := selectedPSKContact()
	if !ok {
		return
	}
	giu.Separator().Build()
	giu.Label("Shared secret with a contact (experimental):").Build()
	names := make([]string, len(identity.Contacts))
	for n, c := range identity.Contacts {
		names[n] = c.Name
	}
	giu.Combo("##pskc", names[i], names, &pskContact).Size(180).OnChange(func() { pskConfirmRemove = false }).Build()
	c := identity.Contacts[i]
	if c.PSK == nil {
		giu.Row(
			giu.Button("Generate").Size(80, 0).OnClick(generatePSK),
			giu.Tooltip("Make a random secret for this contact, then hand it to them"),
			giu.Button("Import...").Size(80, 0).OnClick(importPSK),
			giu.Tooltip("Use a secret file this contact gave you"),
		).Build()
	} else {
		label := "Remove"
		if pskConfirmRemove {
			label = "Really remove?"
		}
		giu.Row(
			giu.Button("Export...").Size(80, 0).OnClick(exportPSK),
			giu.Tooltip("Save the secret to a file to give to this contact"),
			giu.Button(label+"##rmpsk").Size(110, 0).OnClick(removePSK),
			giu.Tooltip("Volumes made with it can't be opened without it"),
		).Build()
		giu.Label("In use: volumes to and from them need it too").Build()
	}
	giu.Style().SetColor(giu.StyleColorText, YELLOW).To(
		giu.Label("Hand it over in person or on a USB stick:"),
		giu.Label("never send it the way you send volumes."),
		giu.Label("Without it those volumes can't be opened. Your"),
		giu.Label("identity file holds it, so backing that up backs it up."),
	).Build()
}

// ---------- Re-wrap ----------

var splitChunkName = regexp.MustCompile(`(?i)\.pcv\.\d+$`)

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
	in, err := f.Load()
	if in == "" || err != nil {
		return
	}
	g := dialog.File().Title("Save the re-wrapped volume as")
	g.SetStartDir(filepath.Dir(in))
	g.SetInitFilename(strings.TrimSuffix(filepath.Base(in), filepath.Ext(in)) + ".rewrapped.pcv")
	out, err := g.Save()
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

func rewrapSection() {
	giu.Separator().Build()
	giu.Button("Re-wrap a volume... (experimental)").Size(240, 0).OnClick(startRewrap).Build()
	giu.Tooltip("Gives an existing volume the ticked recipients, without re-encrypting its data. Open it with your identity or the password in the main window.").Build()
	giu.Style().SetColor(giu.StyleColorText, YELLOW).To(
		giu.Label("Copies of the old volume that someone already"),
		giu.Label("holds stay open to whoever could open them."),
	).Build()
}
