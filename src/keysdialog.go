package main

// The "Lock for other people" window, in the same card style as the main
// window: your Sharing ID on the left, the people on the right, and the
// less common things (shared secrets, re-wrapping) folded away below.
// The work itself (creating, opening and saving identities, contacts, shared
// secrets, re-wrapping) is in keysui.go and pskui.go.

import (
	"image/color"
	"strconv"

	"github.com/Picocrypt/giu"
	"github.com/Picocrypt/imgui-go"
)

const keysDialogWidth = 780

var uiKeysMore bool // "Shared secrets and re-wrapping" is open

// keysModal is the "Lock for other people" window
func keysModal() giu.Widget {
	return giu.Custom(func() {
		if !showKeys {
			return
		}
		name := "Lock for other people:##" + strconv.Itoa(modalId)
		// A fixed width, centred in the window, never wider than the window itself
		w := float32(keysDialogWidth)
		if m := float32(uiWidthNow()) - 40; w > m {
			w = m
		}
		imgui.SetNextWindowSizeV(v2(sc(w), 0), imgui.ConditionAlways)
		wp := imgui.WindowPos()
		imgui.SetNextWindowPosV(v2(wp.X+imgui.WindowWidth()/2, wp.Y+sc(60)), imgui.ConditionAlways, v2(0.5, 0))
		giu.PopupModal(name).Flags(6).Layout(
			giu.Style().SetDisabled(keysBusy).To(giu.Custom(keysBody)),
			giu.Custom(keysStatusLine),
			giu.Custom(keysFooter),
			sharingHelpModal(),
		).Build()
		giu.OpenPopup(name)
		giu.Update()
	})
}

func keysBody() {
	if mode == "encrypt" {
		label("Choose who can open this file. Each person has a Sharing ID. They do not need your password.", uiMuted)
	} else {
		label("Open your Sharing ID to unlock files that were locked for you.", uiMuted)
	}
	giu.Button("What is a Sharing ID?").OnClick(openSharingHelp).Build()
	gap(2)

	imgui.PushStyleVarVec2(imgui.StyleVarCellPadding, v2(sc(14), sc(4)))
	flags := imgui.TableFlags_SizingStretchSame | imgui.TableFlags_NoSavedSettings | imgui.TableFlags_BordersInnerV | imgui.TableFlags_NoClip
	if imgui.BeginTable("##keys", 2, flags, v2(0, 0), 0) {
		imgui.TableNextRow(0, 0)
		imgui.TableNextColumn()
		sharingIDCard()
		if mode == "encrypt" && identity != nil {
			gap(2)
			switchRow("##sign", "Sign as you", "The people you lock for can see that the file came from you and was not changed.", &signVolumes, true)
		}
		imgui.TableNextColumn()
		peopleCard()
		imgui.EndTable()
	}
	imgui.PopStyleVarV(1)

	gap(4)
	foldHeader("##keysmore", "More: shared secrets, re-wrapping, backup security key", &uiKeysMore)
	if uiKeysMore {
		if imgui.BeginTable("##keysadv", 2, imgui.TableFlags_SizingStretchSame|imgui.TableFlags_NoSavedSettings|imgui.TableFlags_NoClip, v2(0, 0), 0) {
			imgui.TableNextRow(0, 0)
			imgui.TableNextColumn()
			if identity != nil {
				sharedSecretCard()
			} else {
				needsSharingIDCard("Shared secret")
			}
			imgui.TableNextColumn()
			if identity != nil {
				rewrapCard()
			} else {
				needsSharingIDCard("Re-wrap a locked file")
			}
			imgui.TableNextRow(0, 0)
			imgui.TableNextColumn()
			backupKeyCard()
			imgui.TableNextColumn()
			cnsaKeysCard()
			imgui.EndTable()
		}
	}
}

func needsSharingIDCard(title string) {
	cs := cardBegin()
	boldLabel(title, uiText)
	label("Open your Sharing ID first.", uiMuted)
	cardEnd(cs, uiNone, uiLine, sc(1))
}

// backupKeyCard adds a backup security key to a file that was locked with one
func backupKeyCard() {
	cs := cardBegin()
	boldLabel("Add a backup security key", uiText)
	label("For a file that was locked with one security key. Gives it a second key, so losing the first does not lose the file, without locking it again. Type the file's password in the main window first, and have the file's current key ready. Files that use keyfiles are not supported here.", uiMuted)
	giu.Button("Add a backup key to a file...").OnClick(startAddBackupKey).Build()
	label("Any people it was locked for keep access only if they are ticked in the main window's list. A signature on the file is removed.", uiWarn)
	cardEnd(cs, uiNone, uiLine, sc(1))
}

// foldHeader is a full-width row that opens and closes a section
func foldHeader(id, title string, open *bool) {
	cs := cardBegin()
	p := imgui.CursorScreenPos()
	boldLabel(title, uiText)
	c := giu.GetCanvas()
	ax, ay := p.X+cs.w-sc(14), p.Y+imgui.TextLineHeight()/2
	if *open {
		c.AddTriangleFilled(pt(ax-sc(6), ay+sc(3)), pt(ax+sc(6), ay+sc(3)), pt(ax, ay-sc(4)), uiMuted)
	} else {
		c.AddTriangleFilled(pt(ax-sc(6), ay-sc(3)), pt(ax+sc(6), ay-sc(3)), pt(ax, ay+sc(4)), uiMuted)
	}
	if clicked, _ := cardEndClickable(cs, id, false); clicked {
		*open = !*open
	}
}

func sharingIDCard() {
	cs := cardBegin()
	boldLabel("Your Sharing ID", uiText)
	if identity == nil {
		label("A Sharing ID lets people lock files for you, and lets you lock files for them. It is kept in a file protected by a password. A new one uses the newest methods.", uiMuted)
		label("Password for the file", uiMuted)
		giu.InputText(&keysPassword).Flags(giu.InputTextFlagsPassword).Hint("Password").Size(availW() / dpi / dpi).Build()
		label("Type it again, only to create a new one", uiMuted)
		giu.InputText(&keysConfirm).Flags(giu.InputTextFlagsPassword).Hint("Same password again").Size(availW() / dpi / dpi).Build()
		giu.Row(
			giu.Button("Open mine...").OnClick(openIdentity),
			giu.Button("Create one...").OnClick(createIdentity),
		).Build()
		cardEnd(cs, uiNone, uiLine, sc(1))
		return
	}

	label(identity.Public().Fingerprint(), uiText)
	label("Share your public key with people who want to lock files for you. It is not secret.", uiMuted)
	giu.Row(
		giu.Button("Copy key").OnClick(func() {
			// An upgraded key is too long to paste: this is the short legacy
			// key, which also works for people on older versions
			setClipboard(identity.LegacyPublic().String())
			if identity.Upgraded() {
				setKeysStatus("Short key copied. Use Save .pub to share your full key.", GREEN)
			} else {
				setKeysStatus("Public key copied", GREEN)
			}
		}),
		giu.Button("Save .pub").OnClick(savePublicKey),
		giu.Button("Close").OnClick(closeIdentity),
	).Build()
	if !identity.Upgraded() {
		label("Your Sharing ID uses older keys. Upgrading adds the newest quantum-resistant ones, and your old keys keep working. People you lock for then need your new key file.", uiMuted)
		giu.Button("Upgrade my Sharing ID").OnClick(upgradeIdentity).Build()
	} else {
		label("Your Sharing ID is upgraded", strengthColors[4])
	}
	cardEnd(cs, uiNone, uiLine, sc(1))
}

func peopleCard() {
	cs := cardBegin()
	if mode == "encrypt" && cnsaMode {
		// CNSA 2.0 mode locks for CNSA keys, not Sharing IDs: they live in the
		// CNSA keys card under More
		boldLabel("Who can open it", uiText)
		label("Government (CNSA 2.0) is selected. It locks files for CNSA keys, not for the Sharing IDs below. Open \"More\" to choose people.", uiMuted)
		label(strconv.Itoa(len(chosenCNSARecipients()))+" chosen", uiText)
		cardEnd(cs, uiNone, uiLine, sc(1))
		return
	}
	if mode == "encrypt" {
		boldLabel("Who can open it", uiText)
	} else {
		boldLabel("People you know", uiText)
	}

	any := false
	if identity != nil && mode == "encrypt" {
		any = true
		giu.Checkbox("You##self", &encryptToSelf).Build()
	}
	if identity != nil {
		for i := 0; i < len(identity.Contacts); i++ {
			any = true
			c := identity.Contacts[i]
			idx := strconv.Itoa(i)
			name := c.Name
			if c.PSK != nil {
				name += " (shared secret)"
			}
			if identity.Upgraded() && !c.Key.Upgraded() {
				name += " (older ID)"
			}
			giu.Row(
				giu.Custom(func() {
					if mode == "encrypt" && i < len(contactSelected) {
						giu.Checkbox(name+"##c"+idx, &contactSelected[i]).Build()
					} else {
						giu.Label(name).Build()
					}
				}),
				giu.Tooltip(contactTooltip(c)),
				giu.SmallButton("Remove##rc"+idx).OnClick(func() {
					identity.RemoveContact(i)
					if i < len(contactSelected) {
						contactSelected = append(contactSelected[:i], contactSelected[i+1:]...)
					}
					saveIdentity()
				}),
			).Build()
		}
	}
	for i := 0; i < len(extraRecipients); i++ {
		any = true
		idx := strconv.Itoa(i)
		giu.Row(
			giu.Label(extraRecipients[i].Fingerprint()),
			giu.SmallButton("Remove##rx"+idx).OnClick(func() {
				extraRecipients = append(extraRecipients[:i], extraRecipients[i+1:]...)
			}),
		).Build()
	}
	if !any {
		label("Nobody added yet.", uiMuted)
	}

	gap(2)
	if identity != nil {
		label("Add a person", uiMuted)
		w := availW()
		bw := sc(150)
		giu.Row(
			giu.InputText(&newContactName).Hint("Their name").Size((w-bw-sc(8))/dpi/dpi),
			giu.Button("From clipboard").Size(bw/dpi, 0).OnClick(addContactFromClipboard),
		).Build()
		giu.Button("From a key file...").OnClick(addContactFromFile).Build()
	} else {
		label("Open your Sharing ID to keep a list of people.", uiMuted)
	}
	if mode == "encrypt" {
		giu.Button("Use one key file without saving it...").OnClick(addPublicKeyFile).Build()
	}
	cardEnd(cs, uiNone, uiLine, sc(1))
}

func sharedSecretCard() {
	cs := cardBegin()
	boldLabel("Shared secret", uiText)
	label("A secret you hand to one person in person or on a USB stick. It is mixed into every file between you, so those files stay private even if every public-key lock failed.", uiMuted)
	i, ok := selectedPSKContact()
	if !ok {
		label("Add a person first.", uiMuted)
		cardEnd(cs, uiNone, uiLine, sc(1))
		return
	}
	names := make([]string, len(identity.Contacts))
	for n, c := range identity.Contacts {
		names[n] = c.Name
	}
	giu.Combo("##pskc", names[i], names, &pskContact).Size(220).OnChange(func() { pskConfirmRemove = false }).Build()
	if identity.Contacts[i].PSK == nil {
		giu.Row(
			giu.Button("Make one").OnClick(generatePSK),
			giu.Button("Import...").OnClick(importPSK),
		).Build()
	} else {
		remove := "Remove"
		if pskConfirmRemove {
			remove = "Really remove?"
		}
		giu.Row(
			giu.Button("Save to a file...").OnClick(exportPSK),
			giu.Button(remove+"##rmpsk").OnClick(removePSK),
		).Build()
		label("In use. Files to and from this person need it too.", strengthColors[4])
	}
	label("Never send it the way you send locked files. Without it those files cannot be opened. Your Sharing ID file holds it, so backing that up backs it up.", uiWarn)
	cardEnd(cs, uiNone, uiLine, sc(1))
}

func rewrapCard() {
	cs := cardBegin()
	boldLabel("Re-wrap a locked file", uiText)
	label("Gives an existing locked file the people ticked above without locking it again. Open it with your Sharing ID, or with the password in the main window.", uiMuted)
	giu.Button("Re-wrap a file...").OnClick(startRewrap).Build()
	label("Copies of the old file that someone already holds stay open to whoever could open them.", uiWarn)
	cardEnd(cs, uiNone, uiLine, sc(1))
}

func keysStatusLine() {
	if keysStatus != "" {
		label(keysStatus, color.RGBA(keysStatusColor))
	}
}

func keysFooter() {
	gap(2)
	bw := sc(120)
	p := imgui.CursorScreenPos()
	imgui.SetCursorScreenPos(v2(p.X+availW()-bw, p.Y))
	giu.Style().
		SetColor(giu.StyleColorButton, uiAccent).
		SetColor(giu.StyleColorButtonHovered, uiAccentHov).
		SetColor(giu.StyleColorButtonActive, uiAccentDark).
		SetColor(giu.StyleColorText, uiWhite).
		SetDisabled(keysBusy).
		To(giu.Button("Done").Size(bw/dpi, 38).OnClick(func() {
			giu.CloseCurrentPopup()
			showKeys = false
			keysPassword, keysConfirm, keysStatus = "", "", ""
		})).Build()
}

// ---------- "What is a Sharing ID?" ----------

var (
	showSharingHelp bool
	uiMainPos       imgui.Vec2 // the main window, so pop-ups can be centred in it
	uiMainW         float32
)

func openSharingHelp() {
	showSharingHelp = true
	giu.Update()
}

// sharingHelpModal explains Sharing IDs in plain words. It is built inside
// the Sharing ID window when that is open, otherwise in the main window.
func sharingHelpModal() giu.Widget {
	return giu.Custom(func() {
		if !showSharingHelp {
			return
		}
		const name = "What is a Sharing ID?##help"
		w := float32(640)
		if m := float32(uiWidthNow()) - 40; w > m {
			w = m
		}
		imgui.SetNextWindowSizeV(v2(sc(w), 0), imgui.ConditionAlways)
		imgui.SetNextWindowPosV(v2(uiMainPos.X+uiMainW/2, uiMainPos.Y+sc(40)), imgui.ConditionAlways, v2(0.5, 0))
		giu.PopupModal(name).Flags(6).Layout(giu.Custom(sharingHelpBody)).Build()
		giu.OpenPopup(name)
		giu.Update()
	})
}

func drawKeyIcon(c *giu.Canvas, x, y, size float32, col color.RGBA) {
	r := size * 0.2
	cx, cy := x+size*0.3, y+size*0.3
	c.AddCircle(pt(cx, cy), r, col, 24, size*0.1)
	// shaft and teeth
	sx, sy := cx+r*0.75, cy+r*0.75
	ex, ey := x+size*0.88, y+size*0.88
	c.AddLine(pt(sx, sy), pt(ex, ey), col, size*0.1)
	c.AddLine(pt(ex-size*0.18, ey-size*0.18), pt(ex-size*0.18+size*0.1, ey-size*0.18-size*0.1), col, size*0.09)
	c.AddLine(pt(ex-size*0.02, ey-size*0.02), pt(ex-size*0.02+size*0.1, ey-size*0.02-size*0.1), col, size*0.09)
}

func helpStep(n int, text string) {
	label(strconv.Itoa(n)+".  "+text, uiText)
}

func sharingHelpBody() {
	boldLabel("Sharing IDs in plain words", uiText)
	label("A Sharing ID lets you send a locked file to someone without ever telling them a password, and lets them do the same for you. Think of a padlock and its key.", uiText)
	gap(2)

	imgui.PushStyleVarVec2(imgui.StyleVarCellPadding, v2(sc(8), sc(4)))
	if imgui.BeginTable("##helpkeys", 2, imgui.TableFlags_SizingStretchSame|imgui.TableFlags_NoSavedSettings|imgui.TableFlags_NoClip, v2(0, 0), 0) {
		imgui.TableNextRow(0, 0)
		imgui.TableNextColumn()
		cs := cardBegin()
		p := imgui.CursorScreenPos()
		icon := sc(40)
		drawLockIcon(giu.GetCanvas(), p.X, p.Y, icon, uiAccent)
		gap(40)
		boldLabel("Your public key: the padlock", uiText)
		label("Give it to anyone. Email it, post it, put it on a website. People use it to lock files for you. It cannot open anything.", uiMuted)
		cardEnd(cs, uiTint, uiAccent, sc(1))

		imgui.TableNextColumn()
		cs = cardBegin()
		p = imgui.CursorScreenPos()
		drawKeyIcon(giu.GetCanvas(), p.X, p.Y, icon, uiAccent)
		gap(40)
		boldLabel("Your private key: the key", uiText)
		label("It stays inside your Sharing ID file, protected by your password. It is the only thing that opens files locked for you. Never share it.", uiMuted)
		cardEnd(cs, uiTint, uiAccent, sc(1))
		imgui.EndTable()
	}
	imgui.PopStyleVarV(1)

	gap(4)
	boldLabel("To send a file to Sam", uiText)
	helpStep(1, "Ask Sam for their public key. It is a short code, or a file ending in .pub.")
	helpStep(2, "Press \"Choose people...\" and add Sam from the clipboard or from the key file.")
	helpStep(3, "Tick Sam's name and lock the file. Only Sam can open it, and nobody has to share a password.")
	gap(2)
	boldLabel("To get a file from Sam", uiText)
	helpStep(1, "Make your own Sharing ID once: \"Choose people...\", then \"Create one...\".")
	helpStep(2, "Send Sam your public key with \"Copy key\" or \"Save .pub\".")
	helpStep(3, "When Sam sends a locked file, drop it into ZeeCrypt, open your Sharing ID, and press Open my file.")
	gap(2)
	boldLabel("Good to know", uiText)
	label("-  Back up your Sharing ID file and remember its password. If either is lost, files locked for you can never be opened.", uiText)
	label("-  The fingerprint is a short code that identifies a key. Check it with the person by phone or in person to be sure a key really is theirs.", uiText)
	label("-  New Sharing IDs use the newest methods, built to resist future quantum computers. Older ones keep working.", uiText)

	gap(4)
	bw := sc(120)
	p := imgui.CursorScreenPos()
	imgui.SetCursorScreenPos(v2(p.X+availW()-bw, p.Y))
	giu.Style().
		SetColor(giu.StyleColorButton, uiAccent).
		SetColor(giu.StyleColorButtonHovered, uiAccentHov).
		SetColor(giu.StyleColorButtonActive, uiAccentDark).
		SetColor(giu.StyleColorText, uiWhite).
		To(giu.Button("Got it").Size(bw/dpi, 38).OnClick(func() {
			giu.CloseCurrentPopup()
			showSharingHelp = false
		})).Build()
}
