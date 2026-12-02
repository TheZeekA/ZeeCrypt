package main

import (
	"strings"
	"testing"

	"ZeeCrypt/keys"
	"ZeeCrypt/volume"
)

func rowValue(rows [][2]string, name string) (string, bool) {
	for _, r := range rows {
		if r[0] == name {
			return r[1], true
		}
	}
	return "", false
}

// The "What protects this file" box must describe what will really be written.
func TestProtectionRowsFollowTheOptions(t *testing.T) {
	setup()
	defer setup()
	mode = "encrypt"
	password, cpassword = "correct horse battery staple", "correct horse battery staple"

	rows := protectionRows()
	if v, _ := rowValue(rows, "Cipher"); !strings.Contains(v, "XChaCha20") || strings.Contains(v, "Serpent") {
		t.Fatalf("standard cipher row = %q", v)
	}
	if v, _ := rowValue(rows, "Password check"); !strings.Contains(v, "4 passes") {
		t.Fatalf("standard password check = %q", v)
	}

	uiLevel, paranoid = 1, true
	rows = protectionRows()
	if v, _ := rowValue(rows, "Cipher"); !strings.Contains(v, "Serpent") {
		t.Fatalf("extra strong cipher row = %q", v)
	}
	if v, _ := rowValue(rows, "Password check"); !strings.Contains(v, "8 passes") {
		t.Fatalf("extra strong password check = %q", v)
	}
	if v, _ := rowValue(rows, "Tamper check"); !strings.Contains(v, "HMAC-SHA3") {
		t.Fatalf("extra strong tamper check = %q", v)
	}

	useSecurityKey = true
	defer func() { useSecurityKey = false }()
	if v, _ := rowValue(protectionRows(), "Opens with"); !strings.Contains(v, "security key") {
		t.Fatalf("opens-with row = %q", v)
	}
}

// Maximum (Future-proof) refuses anyone whose Sharing ID is not upgraded, before any work starts.
func TestMaximumNeedsUpgradedKeys(t *testing.T) {
	setup()
	defer func() { setup(); extraRecipients = nil }()
	mode = "encrypt"
	uiLevel, paranoid = 2, true
	password, cpassword = "x", "x"

	legacy, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	extraRecipients = []keys.PublicKey{legacy.Public()}

	onClickStartButton()
	if !strings.Contains(mainStatus, "Maximum needs") || mainStatusColor != RED {
		t.Fatalf("status = %q", mainStatus)
	}
	if showProgress || working {
		t.Fatal("work started despite the refusal")
	}
}

// The step circle, the level names and the open-with logic for a decrypting volume.
func TestLevelNamesAndNeedsPassword(t *testing.T) {
	for l, want := range map[int]string{0: "Standard", 1: "Extra strong", 2: "Maximum (Future-proof)"} {
		if got := levelName(l); got != want {
			t.Fatalf("levelName(%d) = %q", l, got)
		}
	}
	setup()
	defer setup()
	mode = "decrypt"
	if !needsPassword() { // an older volume has no stanza information
		t.Fatal("older volumes need a password")
	}
	volumeHasRecipients = true
	if needsPassword() {
		t.Fatal("a recipients-only volume does not need a password")
	}
	volumeHasPassword = true
	if !needsPassword() {
		t.Fatal("a volume with a password stanza needs one")
	}
}

// A legacy signature in the name of a contact whose key is upgraded gets a calm
// warning (not a name, and not a scary one: genuine older files look the same)
func TestDowngradedSignatureStatus(t *testing.T) {
	s := volume.SignatureStatus{Signed: true, Valid: true, DowngradedFrom: "Alice"}
	msg, col := signatureStatus(s)
	if col != YELLOW || !strings.Contains(msg, "Alice") || strings.Contains(msg, "signed by Alice") {
		t.Fatalf("status = %q (%v)", msg, col)
	}
	s.DowngradedFrom, s.Name = "", "Lee"
	if msg, col := signatureStatus(s); col != GREEN || !strings.Contains(msg, "signed by Lee") {
		t.Fatalf("legacy contact status = %q (%v)", msg, col)
	}
}
