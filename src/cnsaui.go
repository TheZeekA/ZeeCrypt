package main

// CNSA 2.0 mode in the app: the "Government (CNSA 2.0)" strength level, the
// recipients it uses, and the CNSA keys card in the "Lock for other people"
// window. The format is in volume/cnsa.go and the keys in keys/cnsa.go. This
// is an algorithm-compliant mode, not a validated one: nothing here may call
// it "approved" or "certified".

import (
	"errors"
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

const cnsaLevel = 3 // index in levelInfos

var (
	cnsaMode     bool                 // encrypt in CNSA 2.0 mode
	cnsaSelected []bool               // parallel to identity.CNSAContacts
	cnsaExtra    []keys.CNSAPublicKey // from key files, not saved as contacts
	volumeIsCNSA bool                 // the dropped volume is a CNSA 2.0 mode volume
)

// chosenCNSARecipients are the CNSA keys chosen for encryption
func chosenCNSARecipients() []volume.Recipient {
	var out []volume.Recipient
	if identity != nil {
		if encryptToSelf && identity.HasCNSA() {
			out = append(out, identity.CNSAPublic().Recipient(nil))
		}
		for i, c := range identity.CNSAContacts {
			if i < len(cnsaSelected) && cnsaSelected[i] {
				out = append(out, c.Recipient())
			}
		}
	}
	for _, k := range cnsaExtra {
		out = append(out, k.Recipient(nil))
	}
	return out
}

// recipientCount is how many people the current mode will lock the file for
func recipientCount() int {
	if cnsaMode {
		return len(chosenCNSARecipients())
	}
	return len(recipients())
}

// cnsaProblem is why the current choices can't be used in CNSA 2.0 mode, or ""
func cnsaProblem() string {
	switch {
	case deniability:
		return "Hidden-file mode isn't available in CNSA 2.0 mode: its layer uses ChaCha20 and Argon2id."
	case useSecurityKey:
		return "Security keys aren't available in CNSA 2.0 mode."
	case paranoid:
		return "Extra strong isn't available in CNSA 2.0 mode: Serpent isn't a CNSA 2.0 cipher."
	case signVolumes && (identity == nil || !identity.HasCNSA()):
		return "Signing in CNSA 2.0 mode needs CNSA keys. Create them under Choose people, More."
	case password == "" && len(keyfiles) == 0 && len(chosenCNSARecipients()) == 0:
		return "Choose a password, or CNSA keys for the people to lock it for."
	}
	return ""
}

// cnsaIdentities is what to try on a CNSA 2.0 mode volume
func cnsaIdentities(keyfileKey []byte) []volume.Identity {
	var ids []volume.Identity
	if identity != nil && identity.HasCNSA() {
		ids = append(ids, identity.CNSAOpener())
	}
	if password != "" || keyfileKey != nil || len(ids) == 0 {
		ids = append(ids, volume.PasswordCNSA{Password: []byte(password), KeyfileKey: keyfileKey})
	}
	return ids
}

// cnsaRecipients is who a new CNSA 2.0 mode volume is encrypted for
func cnsaRecipients(keyfileKey []byte) []volume.Recipient {
	var rs []volume.Recipient
	if password != "" || keyfileKey != nil {
		rs = append(rs, volume.PasswordCNSA{Password: []byte(password), KeyfileKey: keyfileKey})
	}
	return append(rs, chosenCNSARecipients()...)
}

// cnsaProtectionRows is the "What protects this file" list in CNSA 2.0 mode
func cnsaProtectionRows() [][2]string {
	rows := [][2]string{{"Level", levelName(cnsaLevel)}, {"Cipher", "AES-256 (CTR)"}}
	hasPW := password != "" || len(keyfiles) > 0
	if hasPW {
		rows = append(rows, [2]string{"Password check", "PBKDF2-HMAC-SHA-512, 3,000,000 rounds"})
	}
	var opens []string
	if hasPW {
		s := "Password"
		if password == "" {
			s = "Keyfiles"
		} else if len(keyfiles) > 0 {
			s = "Password + keyfiles"
		}
		opens = append(opens, s)
	}
	if n := len(chosenCNSARecipients()); n > 0 {
		if n == 1 {
			opens = append(opens, "the person you chose")
		} else {
			opens = append(opens, "any of the "+strconv.Itoa(n)+" people you chose")
		}
	}
	if len(opens) == 0 {
		opens = append(opens, "(choose a password above)")
	}
	rows = append(rows, [2]string{"Opens with", strings.Join(opens, ", or ")})
	rows = append(rows, [2]string{"Tamper check", "HMAC-SHA-384 on every 1 MiB block"})
	if len(chosenCNSARecipients()) > 0 {
		rows = append(rows, [2]string{"Locking for people", "ML-KEM-1024"})
		if signVolumes && identity != nil && identity.HasCNSA() {
			rows = append(rows, [2]string{"Signed by you", "ML-DSA-87"})
		}
	}
	if reedsolo {
		rows = append(rows, [2]string{"Repair data", "Included"})
	}
	return rows
}

// ---------- CNSA keys (identity) ----------

func cnsaKeysCard() {
	cs := cardBegin()
	boldLabel("CNSA 2.0 keys", uiText)
	label("A separate pair of keys (ML-KEM-1024 and ML-DSA-87) for the Government (CNSA 2.0) strength level. People need your CNSA key file to lock files for you in that mode. It is not an approved or certified product: it uses the same algorithms.", uiMuted)
	if identity == nil {
		label("Open your Sharing ID to keep CNSA keys and a list of people.", uiMuted)
		for i := 0; i < len(cnsaExtra); i++ {
			idx := strconv.Itoa(i)
			giu.Row(
				giu.Label(cnsaExtra[i].Fingerprint()),
				giu.SmallButton("Remove##rcx"+idx).OnClick(func() {
					cnsaExtra = append(cnsaExtra[:i], cnsaExtra[i+1:]...)
				}),
			).Build()
		}
		if mode == "encrypt" {
			giu.Button("Use one CNSA key file without saving it...").OnClick(addCNSAKeyFile).Build()
		}
		cardEnd(cs, uiNone, uiLine, sc(1))
		return
	}
	if !identity.HasCNSA() {
		giu.Button("Create my CNSA keys").OnClick(createCNSAKeys).Build()
		label("This makes your Sharing ID file unreadable by ZeeCrypt versions before 4.2. Back it up first.", uiWarn)
	} else {
		label(identity.CNSAPublic().Fingerprint(), uiText)
		giu.Button("Save my CNSA key file...").OnClick(saveCNSAPublicKey).Build()
	}

	for i := 0; i < len(identity.CNSAContacts); i++ {
		c := identity.CNSAContacts[i]
		idx := strconv.Itoa(i)
		name := c.Name
		if c.PSK != nil {
			name += " (shared secret)"
		}
		giu.Row(
			giu.Custom(func() {
				if mode == "encrypt" && i < len(cnsaSelected) {
					giu.Checkbox(name+"##cn"+idx, &cnsaSelected[i]).Build()
				} else {
					giu.Label(name).Build()
				}
			}),
			giu.Tooltip(c.Key.Fingerprint()),
			giu.SmallButton("Remove##rcn"+idx).OnClick(func() {
				identity.RemoveCNSAContact(i)
				if i < len(cnsaSelected) {
					cnsaSelected = append(cnsaSelected[:i], cnsaSelected[i+1:]...)
				}
				saveIdentity()
			}),
		).Build()
	}
	for i := 0; i < len(cnsaExtra); i++ {
		idx := strconv.Itoa(i)
		giu.Row(
			giu.Label(cnsaExtra[i].Fingerprint()),
			giu.SmallButton("Remove##rcx"+idx).OnClick(func() {
				cnsaExtra = append(cnsaExtra[:i], cnsaExtra[i+1:]...)
			}),
		).Build()
	}
	giu.InputText(&newContactName).Hint("Their name").Build()
	giu.Button("Add a person from a CNSA key file...").OnClick(addCNSAContactFromFile).Build()
	if mode == "encrypt" {
		giu.Button("Use one CNSA key file without saving it...").OnClick(addCNSAKeyFile).Build()
	}
	cardEnd(cs, uiNone, uiLine, sc(1))
}

func createCNSAKeys() {
	id, path, pw := identity, identityPath, identityPassword
	keysBusy = true
	setKeysStatus("Generating keys...", NEUTRAL)
	go func() {
		defer func() { keysBusy = false; giu.Update() }()
		if err := id.AddCNSA(); err != nil {
			setKeysStatus("Couldn't create the CNSA keys", RED)
			return
		}
		if err := id.Save(path, pw); err != nil {
			setKeysStatus("Created, but couldn't save the identity file", RED)
			return
		}
		setKeysStatus("Created. Save your CNSA key file and give it to the people who lock files for you.", GREEN)
	}()
}

func readCNSAKeyFile(path string) (keys.CNSAPublicKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return keys.CNSAPublicKey{}, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 128*1024))
	if err != nil {
		return keys.CNSAPublicKey{}, err
	}
	lines := nonCommentLines(string(b))
	if len(lines) == 0 {
		return keys.CNSAPublicKey{}, errors.New("no CNSA key in that file")
	}
	// a key is wrapped over several lines
	return keys.ParseCNSAPublicKey(strings.Join(lines, ""))
}

func nonCommentLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

func saveCNSAPublicKey() {
	f := dialog.File().Title("Save your CNSA key file")
	f.SetStartDir(startDir())
	f.SetInitFilename(strings.TrimSuffix(filepath.Base(identityPath), ".zeecrypt") + ".cnsa.pub")
	path, err := raised(f.Save)
	if path == "" || err != nil {
		return
	}
	pub := identity.CNSAPublic()
	content := "# ZeeCrypt CNSA 2.0 public key, fingerprint " + pub.Fingerprint() + "\n" + wrapText(pub.String(), 76) + "\n"
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		setKeysStatus("Couldn't save the key file", RED)
		return
	}
	setKeysStatus("Saved "+filepath.Base(path), GREEN)
}

func addCNSAContactFromFile() {
	f := dialog.File().Title("Choose their CNSA key file")
	f.SetStartDir(startDir())
	path, err := raised(f.Load)
	if path == "" || err != nil {
		return
	}
	key, err := readCNSAKeyFile(path)
	if err != nil {
		setKeysStatus("Not a ZeeCrypt CNSA 2.0 key", RED)
		return
	}
	n := len(identity.CNSAContacts)
	if err := identity.AddCNSAContact(newContactName, key); err != nil {
		setKeysStatus(err.Error(), RED)
		return
	}
	if len(identity.CNSAContacts) > n {
		cnsaSelected = append(cnsaSelected, mode == "encrypt")
	}
	newContactName = ""
	saveIdentity()
}

func addCNSAKeyFile() {
	f := dialog.File().Title("Choose a CNSA key file")
	f.SetStartDir(startDir())
	path, err := raised(f.Load)
	if path == "" || err != nil {
		return
	}
	key, err := readCNSAKeyFile(path)
	if err != nil {
		setKeysStatus("Not a ZeeCrypt CNSA 2.0 key", RED)
		return
	}
	for _, k := range cnsaExtra {
		if k.Equal(key) {
			setKeysStatus("Already a recipient", NEUTRAL)
			return
		}
	}
	cnsaExtra = append(cnsaExtra, key)
	setKeysStatus("Added "+filepath.Base(path), GREEN)
}
