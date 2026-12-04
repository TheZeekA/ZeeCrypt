package main

// Public keys in the UI: your identity (create / open / copy your public
// key), contacts, which public keys to encrypt to, and signing.

import (
	"errors"
	"image/color"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"ZeeCrypt/keys"
	"ZeeCrypt/volume"

	"github.com/Picocrypt/dialog"
	"github.com/Picocrypt/giu"
)

var (
	identity         *keys.Identity
	identityPath     string
	identityPassword string // kept while the identity is open, to save contact changes

	showKeys        bool
	keysPassword    string
	keysConfirm     string
	keysStatus      string
	keysStatusColor color.RGBA
	keysBusy        bool
	newContactName  string

	// Encryption choices
	encryptToSelf   bool
	contactSelected []bool           // parallel to identity.Contacts
	extraRecipients []keys.PublicKey // from .pub files, not saved as contacts
	signVolumes     bool
	useSecurityKey  bool // FIDO2 second factor with the password
	// backupSecurityKey: also register a second (backup) security key, so
	// losing the main one does not lose the file. On unless turned off.
	backupSecurityKey = true

	pskContact       int32 // contact picked in the shared-secret section
	pskConfirmRemove bool  // the next click on Remove really removes it

	// What the dropped v3 volume can be opened with
	volumeHasRecipients bool
	volumeHasPassword   bool
	volumeHasFIDO2      bool
	volumeFIDO2Keys     int // how many security keys can open the dropped volume

	// The last decryption's signature, for the final status
	lastSignature volume.SignatureStatus
)

// recipients are the public keys chosen for encryption
func recipients() []keys.PublicKey {
	var out []keys.PublicKey
	if identity != nil {
		if encryptToSelf {
			out = append(out, identity.Public())
		}
		for i, c := range identity.Contacts {
			if i < len(contactSelected) && contactSelected[i] {
				out = append(out, c.Key)
			}
		}
	}
	return append(out, extraRecipients...)
}

// chosenRecipients are the chosen public keys as volume recipients: each one
// uses the strongest suite its key supports, and a contact's shared secret
// is mixed in automatically
func chosenRecipients() []volume.Recipient {
	var out []volume.Recipient
	if identity != nil {
		if encryptToSelf {
			out = append(out, identity.Public().Recipient())
		}
		for i, c := range identity.Contacts {
			if i < len(contactSelected) && contactSelected[i] {
				out = append(out, c.Recipient())
			}
		}
	}
	for _, k := range extraRecipients {
		out = append(out, k.Recipient())
	}
	return out
}

// isRecipientStanza reports whether a stanza type is a public-key recipient
// (any suite)
func isRecipientStanza(t byte) bool {
	switch t {
	case volume.StanzaRecipient, volume.StanzaRecipientPSK, volume.StanzaPQ, volume.StanzaPQPSK,
		volume.StanzaCNSAKEM, volume.StanzaCNSAKEMPSK:
		return true
	}
	return false
}

// hasCredentials: enough has been entered to start
func hasCredentials() bool {
	if password != "" || len(keyfiles) > 0 {
		return true
	}
	if mode == "encrypt" {
		return recipientCount() > 0
	}
	return identity != nil && volumeHasRecipients
}

// publicKeysLabel summarizes the public-key choices for the main window
func publicKeysLabel() string {
	if mode == "decrypt" {
		switch {
		case volumeHasFIDO2:
			return "Password + security key"
		case !volumeHasRecipients:
			return "Not applicable"
		case identity != nil:
			return "Using your identity"
		default:
			return "Open your identity"
		}
	}
	var s string
	switch n := recipientCount(); {
	case n == 0:
		s = "None"
	case n == 1 && encryptToSelf:
		s = "To you"
	case n == 1:
		s = "To 1 person"
	default:
		s = "To " + strconv.Itoa(n) + " people"
	}
	if signVolumes && identity != nil {
		s += ", signed"
	}
	if useSecurityKey {
		if s == "None" {
			return "Security key"
		}
		s += ", security key"
	}
	return s
}

// noteVolumeStanzas records what a v3 volume can be opened with, for the UI
func noteVolumeStanzas(path string) {
	volumeHasRecipients, volumeHasPassword, volumeHasFIDO2, volumeFIDO2Keys = false, false, false, 0
	volumeIsCNSA = false
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	h, err := volume.ReadHeader(f, true)
	if err != nil {
		return
	}
	volumeIsCNSA = h.Flags.CNSA
	for _, s := range h.Stanzas {
		switch {
		case isRecipientStanza(s.Type):
			volumeHasRecipients = true
		case s.Type == volume.StanzaPassword || s.Type == volume.StanzaCNSAPass:
			volumeHasPassword = true
		case s.Type == volume.StanzaFIDO2:
			volumeHasFIDO2 = true
			volumeFIDO2Keys++
		}
	}
}

// signatureStatus is the final status line after a decryption
func signatureStatus(s volume.SignatureStatus) (string, color.RGBA) {
	// A signer's name or fingerprint is only ever shown for a signature that
	// verified; for a hybrid signature that means both halves
	switch {
	case !s.Signed:
		return "Completed", GREEN
	case !s.Valid && s.CNSA:
		return "Completed, but its signature FAILED (ML-DSA-87 didn't verify): don't trust who sent it", RED
	case s.CNSA && s.Name != "":
		return "Completed (signed by " + s.Name + ", ML-DSA-87)", GREEN
	case s.CNSA:
		return "Completed (signed by unknown " + volume.SigningFingerprintCNSA(s.MLDSAKey) + ", ML-DSA-87)", YELLOW
	case !s.Valid && s.Hybrid:
		return "Completed, but its signature FAILED (one of two didn't verify): don't trust who sent it", RED
	case !s.Valid:
		return "Completed, but its signature is invalid", YELLOW
	case s.DowngradedFrom != "":
		// Valid, but only with the old signature type, in the name of someone
		// whose key is upgraded and who therefore signs with both. Genuine
		// older files look the same, so this is a calm warning, not an alarm.
		return "Completed, but it uses only the old signature type, so it can't be confirmed as from " + s.DowngradedFrom + ". Their key is upgraded: don't rely on who sent it.", YELLOW
	case s.Name != "" && s.Hybrid:
		return "Completed (signed by " + s.Name + ")", GREEN
	case s.Name != "":
		return "Completed (signed by " + s.Name + ", legacy signature)", GREEN
	case s.Hybrid:
		return "Completed (signed by unknown " + volume.SigningFingerprint(s.Key, s.SLHKey) + ")", YELLOW
	default:
		return "Completed (signed by unknown " + volume.Fingerprint(s.Key) + ", legacy signature)", YELLOW
	}
}

func setKeysStatus(s string, c color.RGBA) {
	keysStatus, keysStatusColor = s, c
	giu.Update()
}

// saveIdentity writes contact changes back to the identity file
func saveIdentity() {
	if identity == nil || identityPath == "" {
		return
	}
	keysBusy = true
	setKeysStatus("Saving...", NEUTRAL)
	id, path, pw := identity, identityPath, identityPassword
	go func() {
		defer func() { keysBusy = false; giu.Update() }()
		if err := id.Save(path, pw); err != nil {
			setKeysStatus("Couldn't save the identity file", RED)
			return
		}
		setKeysStatus("Saved", GREEN)
	}()
}

func startDir() string {
	switch {
	case identityPath != "":
		return filepath.Dir(identityPath)
	case len(onlyFiles) > 0:
		return filepath.Dir(onlyFiles[0])
	case len(onlyFolders) > 0:
		return filepath.Dir(onlyFolders[0])
	}
	home, _ := os.UserHomeDir()
	return home
}

func createIdentity() {
	if keysPassword == "" || keysPassword != keysConfirm {
		setKeysStatus("Enter the same password twice", RED)
		return
	}
	f := dialog.File().Title("Save your identity")
	f.SetStartDir(startDir())
	f.SetInitFilename("my-identity.zeecrypt")
	path, err := raised(f.Save)
	if path == "" || err != nil {
		return
	}
	if !strings.HasSuffix(strings.ToLower(path), ".zeecrypt") {
		path += ".zeecrypt"
	}
	if _, err := os.Stat(path); err == nil {
		setKeysStatus("That file already exists", RED)
		return
	}
	pw := keysPassword
	keysBusy = true
	setKeysStatus("Creating...", NEUTRAL)
	go func() {
		defer func() { keysBusy = false; giu.Update() }()
		id, err := keys.Generate()
		if err == nil {
			// New Sharing IDs start with the newest keys (ML-KEM-1024,
			// FrodoKEM-640, SLH-DSA); the older ones stay inside it
			err = id.Upgrade()
		}
		if err == nil {
			err = id.Save(path, pw)
		}
		if err != nil {
			setKeysStatus("Couldn't create the identity", RED)
			return
		}
		useIdentity(id, path, pw)
		setKeysStatus("Created. Back up this file and its password!", GREEN)
	}()
}

func openIdentity() {
	if keysPassword == "" {
		setKeysStatus("Enter the identity's password first", RED)
		return
	}
	f := dialog.File().Title("Open your identity")
	f.SetStartDir(startDir())
	path, err := raised(f.Load)
	if path == "" || err != nil {
		return
	}
	pw := keysPassword
	keysBusy = true
	setKeysStatus("Opening...", NEUTRAL)
	go func() {
		defer func() { keysBusy = false; giu.Update() }()
		id, err := keys.Load(path, pw)
		if errors.Is(err, keys.ErrWrongPassword) {
			setKeysStatus("Wrong password for this identity", RED)
			return
		}
		if errors.Is(err, keys.ErrNewerFormat) {
			setKeysStatus("This identity needs a newer ZeeCrypt", RED)
			return
		}
		if err != nil {
			setKeysStatus("Not a ZeeCrypt identity file", RED)
			return
		}
		useIdentity(id, path, pw)
		setKeysStatus("Opened", GREEN)
	}()
}

func useIdentity(id *keys.Identity, path, pw string) {
	identity, identityPath, identityPassword = id, path, pw
	keysPassword, keysConfirm = "", ""
	contactSelected = make([]bool, len(id.Contacts))
	cnsaSelected = make([]bool, len(id.CNSAContacts))
	encryptToSelf = true
	giu.Update()
}

func closeIdentity() {
	identity, identityPath, identityPassword = nil, "", ""
	contactSelected, cnsaSelected = nil, nil
	encryptToSelf, signVolumes = false, false
	setKeysStatus("", NEUTRAL)
}

// readPublicKeyFile reads a .pub file (or any small text file holding a key)
func readPublicKeyFile(path string) (keys.PublicKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return keys.PublicKey{}, err
	}
	defer f.Close()
	// An upgraded public key is about 20 KB of text
	b, err := io.ReadAll(io.LimitReader(f, 128*1024))
	if err != nil {
		return keys.PublicKey{}, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			return keys.ParsePublicKey(line)
		}
	}
	return keys.PublicKey{}, errors.New("no public key in that file")
}

func addContactFromClipboard() {
	key, err := keys.ParsePublicKey(giu.Context.GetPlatform().GetClipboard())
	if err != nil {
		setKeysStatus("The clipboard doesn't hold a ZeeCrypt public key", RED)
		return
	}
	addContact(key)
}

// addContact adds a contact from a parsed key and saves the identity
func addContact(key keys.PublicKey) {
	n := len(identity.Contacts)
	upgraded, err := identity.AddContactNote(newContactName, key)
	if err != nil {
		setKeysStatus(err.Error(), RED)
		return
	}
	if len(identity.Contacts) > n {
		contactSelected = append(contactSelected, mode == "encrypt")
	}
	newContactName = ""
	saveIdentity()
	if upgraded {
		// saveIdentity set its own status first; say what changed
		setKeysStatus("Contact upgraded: compare their new fingerprint "+key.Fingerprint(), YELLOW)
	}
}

// addContactFromFile adds a contact from a .pub file (how an upgraded key,
// which is too long to paste, is shared)
func addContactFromFile() {
	f := dialog.File().Title("Choose their public key (.pub)")
	f.SetStartDir(startDir())
	path, err := raised(f.Load)
	if path == "" || err != nil {
		return
	}
	key, err := readPublicKeyFile(path)
	if err != nil {
		setKeysStatus("Not a ZeeCrypt public key", RED)
		return
	}
	addContact(key)
}

func addPublicKeyFile() {
	f := dialog.File().Title("Choose a public key (.pub)")
	f.SetStartDir(startDir())
	path, err := raised(f.Load)
	if path == "" || err != nil {
		return
	}
	key, err := readPublicKeyFile(path)
	if err != nil {
		setKeysStatus("Not a ZeeCrypt public key", RED)
		return
	}
	for _, k := range recipients() {
		if k.Equal(key) {
			setKeysStatus("Already a recipient", NEUTRAL)
			return
		}
	}
	extraRecipients = append(extraRecipients, key)
	setKeysStatus("Added "+filepath.Base(path), GREEN)
}

func savePublicKey() {
	f := dialog.File().Title("Save your public key")
	f.SetStartDir(startDir())
	f.SetInitFilename(strings.TrimSuffix(filepath.Base(identityPath), ".zeecrypt") + ".pub")
	path, err := raised(f.Save)
	if path == "" || err != nil {
		return
	}
	pub := identity.Public()
	content := "# ZeeCrypt public key (" + pub.Kind() + "), fingerprint " + pub.Fingerprint() + "\n"
	if pub.Upgraded() {
		content += "# EXPERIMENTAL post-quantum key: share this file, it's too long to paste.\n"
	}
	content += wrapText(pub.String(), 76) + "\n"
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		setKeysStatus("Couldn't save the public key", RED)
		return
	}
	setKeysStatus("Saved "+filepath.Base(path), GREEN)
}

// wrapText breaks s into lines of at most n characters
func wrapText(s string, n int) string {
	var b strings.Builder
	for i := 0; i < len(s); i += n {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(s[i:min(i+n, len(s))])
	}
	return b.String()
}

// upgradeIdentity adds the post-quantum keys to the open identity
func upgradeIdentity() {
	id, path, pw := identity, identityPath, identityPassword
	keysBusy = true
	setKeysStatus("Generating keys...", NEUTRAL)
	go func() {
		defer func() { keysBusy = false; giu.Update() }()
		if err := id.Upgrade(); err != nil {
			setKeysStatus("Couldn't upgrade the identity", RED)
			return
		}
		if err := id.Save(path, pw); err != nil {
			setKeysStatus("Upgraded, but couldn't save the identity file", RED)
			return
		}
		setKeysStatus("Upgraded. Share your new public key (Save .pub) with your contacts.", GREEN)
	}()
}

