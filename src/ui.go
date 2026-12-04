package main

// The main window: plain-language steps, one thing at a time.
//
//	1. your files            4. how strong the lock is (with a summary of
//	2. password                 exactly what protects the file)
//	3. extra locks           5. where to save it, then the big button
//
// Everything here only draws and sets the same globals the old window set;
// the work itself is still done by work()/workV3().

import (
	"image"
	"image/color"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"crypto/rand"
	"errors"
	"unsafe"

	"ZeeCrypt/fido2"

	"github.com/Picocrypt/dialog"
	"github.com/Picocrypt/giu"
	"github.com/Picocrypt/imgui-go"
	"github.com/Picocrypt/zxcvbn-go"
)

const (
	uiEmptyWidth = 560  // before any file is chosen
	uiFormWidth  = 1060 // two columns once there is something to lock or open
)

func uiWidthNow() int {
	if mode == "" {
		return uiEmptyWidth
	}
	return uiFormWidth
}

var (
	uiAccent     = color.RGBA{0x24, 0x6b, 0xdb, 0xff}
	uiAccentDark = color.RGBA{0x1a, 0x52, 0xb0, 0xff}
	uiAccentHov  = color.RGBA{0x32, 0x7a, 0xec, 0xff}
	uiText       = color.RGBA{0x1b, 0x1d, 0x2b, 0xff}
	uiMuted      = color.RGBA{0x5c, 0x61, 0x74, 0xff}
	uiFaint      = color.RGBA{0x9a, 0x9e, 0xae, 0xff}
	uiLine       = color.RGBA{0xc9, 0xcd, 0xda, 0xff}
	uiTint       = color.RGBA{0x24, 0x6b, 0xdb, 0x1c}
	uiWhite      = color.RGBA{0xff, 0xff, 0xff, 0xff}
	uiPanel      = color.RGBA{0xf1, 0xf3, 0xf9, 0xff}
	uiPanelTint  = color.RGBA{0x24, 0x6b, 0xdb, 0x0d}
	uiNone       = color.RGBA{}
	uiWarn       = color.RGBA{0x9a, 0x5a, 0x00, 0xff}
)

var (
	uiLevel   int    // 0 Standard, 1 Extra strong, 2 Maximum (Future-proof)
	uiMore    bool   // "More options" is open
	uiKeyErr  string // why security keys can't be used on this computer, if so
	uiKeyDone bool   // the availability check ran

	// What the dropped volume says about itself (shown when opening it)
	volumeFormat   string
	volumeParanoid bool
	volumeRS       bool
	volumeSigned   bool
)

// ---------- small helpers ----------

func sc(v float32) float32 { return v * dpi }

func pt(x, y float32) image.Point { return image.Pt(int(math.Round(float64(x))), int(math.Round(float64(y)))) }

func v2(x, y float32) imgui.Vec2 { return imgui.Vec2{X: x, Y: y} }

// label draws wrapped text in a colour
func label(s string, col color.RGBA) {
	giu.Style().SetColor(giu.StyleColorText, col).To(giu.Label(s).Wrapped(true)).Build()
}

func gap(h float32) { giu.Dummy(0, h).Build() }

// boldLabel draws a one-line title in bold. The app has a single font weight,
// so the text is drawn twice, a pixel apart.
func boldLabel(s string, col color.RGBA) {
	p := imgui.CursorScreenPos()
	w, h := giu.CalcTextSize(s)
	c := giu.GetCanvas()
	c.AddText(pt(p.X, p.Y), col, s)
	c.AddText(pt(p.X+sc(0.8), p.Y), col, s)
	giu.Dummy((w+sc(1))/dpi, h/dpi).Build()
}

// drawCenteredDigit puts a number in the middle of a circle. The font reports a
// digit about a third wider than it draws, so the measured box is nudged right.
func drawCenteredDigit(c *giu.Canvas, cx, cy float32, s string, col color.RGBA) {
	tw, th := giu.CalcTextSize(s)
	c.AddText(pt(cx-tw/2+tw*0.24, cy-th/2), col, s)
}

func availW() float32 {
	w, _ := giu.GetAvailableRegion()
	return w
}

// ellipsize shortens s with "..." so it fits in maxW pixels
func ellipsize(s string, maxW float32) string {
	if w, _ := giu.CalcTextSize(s); w <= maxW {
		return s
	}
	r := []rune(s)
	for len(r) > 1 {
		r = r[:len(r)-1]
		if w, _ := giu.CalcTextSize(string(r) + "..."); w <= maxW {
			return string(r) + "..."
		}
	}
	return "..."
}

// primaryButton is the big blue button
func primaryButton(text string, disabled bool, onClick func()) {
	giu.Style().
		SetColor(giu.StyleColorButton, uiAccent).
		SetColor(giu.StyleColorButtonHovered, uiAccentHov).
		SetColor(giu.StyleColorButtonActive, uiAccentDark).
		SetColor(giu.StyleColorText, uiWhite).
		SetDisabled(disabled).
		To(giu.Button(text).Size(giu.Auto, 46).OnClick(onClick)).Build()
}

// stepHeader: a numbered circle and a title
func stepHeader(n int, title string) {
	gap(2)
	p := imgui.CursorScreenPos()
	lh := imgui.TextLineHeight()
	r := lh * 0.68
	c := giu.GetCanvas()
	c.AddCircleFilled(pt(p.X+r, p.Y+lh/2), r, uiAccent)
	drawCenteredDigit(c, p.X+r, p.Y+lh/2, strconv.Itoa(n), uiWhite)
	imgui.SetCursorScreenPos(v2(p.X+2*r+sc(10), p.Y))
	boldLabel(title, uiText)
}

// ---------- cards ----------

type cardState struct {
	p imgui.Vec2
	w float32
}

func cardBegin() cardState {
	cs := cardState{p: imgui.CursorScreenPos(), w: availW()}
	gap(2)
	return cs
}

func cardRect(cs cardState, end imgui.Vec2) (image.Point, image.Point) {
	pad := sc(8)
	return pt(cs.p.X-pad, cs.p.Y), pt(cs.p.X+cs.w+pad, end.Y)
}

// cardEnd outlines what was drawn since cardBegin
func cardEnd(cs cardState, fill, border color.RGBA, thick float32) {
	gap(4)
	end := imgui.CursorScreenPos()
	lo, hi := cardRect(cs, end)
	c := giu.GetCanvas()
	if fill.A != 0 {
		c.AddRectFilled(lo, hi, fill, sc(8), 0)
	}
	c.AddRect(lo, hi, border, sc(8), 0, thick)
}

// cardEndClickable is cardEnd for a card that is one big button (it must
// not hold buttons of its own)
func cardEndClickable(cs cardState, id string, selected bool) (clicked, hovered bool) {
	gap(0)
	end := imgui.CursorScreenPos()
	pad := sc(8)
	imgui.SetCursorScreenPos(v2(cs.p.X-pad, cs.p.Y))
	clicked = imgui.InvisibleButton(id, v2(cs.w+2*pad, end.Y-cs.p.Y))
	hovered = imgui.IsItemHovered()
	if hovered {
		imgui.SetMouseCursor(imgui.MouseCursorHand)
	}
	imgui.SetCursorScreenPos(end)
	giu.Dummy(0, 0).Build()
	lo, hi := cardRect(cs, end)
	c := giu.GetCanvas()
	switch {
	case selected:
		c.AddRectFilled(lo, hi, uiTint, sc(8), 0)
		c.AddRect(lo, hi, uiAccent, sc(8), 0, sc(2))
	case hovered:
		c.AddRect(lo, hi, uiAccent, sc(8), 0, sc(1))
	default:
		c.AddRect(lo, hi, uiLine, sc(8), 0, sc(1))
	}
	return
}

// switchRow: a title, a short explanation and an on/off switch
func switchRow(id, title, desc string, v *bool, enabled bool) bool {
	cs := cardBegin()
	ty := imgui.CursorScreenPos().Y
	tcol := uiText
	if !enabled {
		tcol = uiFaint
	}
	boldLabel(title, tcol)
	if desc != "" {
		label(desc, uiMuted)
	}
	clicked, _ := cardEndClickable(cs, id, false)
	changed := false
	if clicked && enabled {
		*v = !*v
		changed = true
	}

	// the switch itself
	lh := imgui.TextLineHeight()
	sw, sh := sc(42), sc(22)
	x := cs.p.X + cs.w - sw
	y := ty + (lh-sh)/2
	c := giu.GetCanvas()
	track := uiLine
	if *v {
		track = uiAccent
	}
	if !enabled {
		track = color.RGBA{0xe2, 0xe4, 0xec, 0xff}
	}
	c.AddRectFilled(pt(x, y), pt(x+sw, y+sh), track, sh/2, 0)
	kx := x + sh/2
	if *v {
		kx = x + sw - sh/2
	}
	c.AddCircleFilled(pt(kx, y+sh/2), sh/2-sc(3), uiWhite)
	return changed
}

// ---------- icons ----------

func drawLockIcon(c *giu.Canvas, x, y, size float32, col color.RGBA) {
	y -= size * 0.125 // the drawing spans 0.25 to 0.94 of the box: lift it to the centre
	bw, bh := size*0.62, size*0.46
	bx, by := x+(size-bw)/2, y+size-bh-size*0.06
	c.AddRectFilled(pt(bx, by), pt(bx+bw, by+bh), col, size*0.08, 0)
	// shackle
	cx := x + size/2
	r := bw * 0.34
	c.PathClear()
	c.PathArcTo(pt(cx, by-size*0.02), r, math.Pi, 2*math.Pi, 16)
	c.PathStroke(col, false, size*0.1)
	c.AddCircleFilled(pt(cx, by+bh*0.45), size*0.055, uiWhite)
}

func drawDocIcon(c *giu.Canvas, x, y, size float32, col color.RGBA) {
	w, h := size*0.58, size*0.74
	dx, dy := x+(size-w)/2, y+(size-h)/2
	c.AddRectFilled(pt(dx, dy), pt(dx+w, dy+h), col, size*0.07, 0)
	for i := 0; i < 3; i++ {
		ly := dy + h*0.3 + float32(i)*h*0.2
		c.AddLine(pt(dx+w*0.2, ly), pt(dx+w*0.8, ly), uiWhite, size*0.05)
	}
}

// ---------- the window ----------

func screenHeight() int {
	var r struct{ l, t, r, b int32 }
	ret, _, _ := user32.NewProc("SystemParametersInfoW").Call(0x30, 0, uintptr(unsafe.Pointer(&r)), 0) // SPI_GETWORKAREA
	if ret == 0 || r.b <= r.t {
		return 900
	}
	return int(r.b - r.t)
}

const uiWindowFlags = 1 | 2 | 4 | 32 | 1<<19 // no title, resize, move, collapse, docking

func draw() {
	if r, ok := takePendingLaunch(); ok {
		applyLaunch(r)
	}
	imgui.PushStyleVarVec2(imgui.StyleVarWindowPadding, v2(sc(20), sc(14)))
	imgui.PushStyleVarVec2(imgui.StyleVarItemSpacing, v2(sc(8), sc(6)))
	imgui.PushStyleVarVec2(imgui.StyleVarFramePadding, v2(sc(10), sc(7)))
	imgui.PushStyleVarFloat(imgui.StyleVarFrameRounding, sc(7))
	imgui.PushStyleVarFloat(imgui.StyleVarWindowRounding, 0)
	imgui.PushStyleVarFloat(imgui.StyleVarGrabRounding, sc(7))
	imgui.PushStyleVarFloat(imgui.StyleVarScrollbarRounding, sc(7))
	defer imgui.PopStyleVarV(7)

	giu.SingleWindow().Flags(uiWindowFlags).Layout(
		giu.Custom(uiModals),
		giu.Custom(func() {
			if giu.IsKeyReleased(giu.KeyEnter) {
				onClickStartButton()
			}
		}),
		giu.Custom(drawHeader),
		giu.Custom(func() {
			if mode == "" {
				drawEmpty()
			} else {
				drawForm()
			}
		}),
		giu.Custom(drawFooter),
		giu.Custom(func() {
			gap(2)
			h := giu.GetCursorPos().Y + int(sc(14))
			if showKeys && h < int(sc(800)) { // room for the Sharing ID window
				h = int(sc(800))
			}
			if max := screenHeight() - int(sc(60)); h > max {
				h = max
			}
			window.SetSize(int(float32(uiWidthNow())*dpi), h)
		}),
	)
}

func drawHeader() {
	p := imgui.CursorScreenPos()
	c := giu.GetCanvas()
	lh := imgui.TextLineHeight()
	c.AddRectFilled(pt(p.X, p.Y), pt(p.X+lh*1.6, p.Y+lh*1.6), uiAccent, sc(8), 0)
	drawLockIcon(c, p.X+lh*0.2, p.Y+lh*0.2, lh*1.2, uiWhite)
	imgui.SetCursorScreenPos(v2(p.X+lh*1.6+sc(12), p.Y))
	boldLabel("ZeeCrypt", uiText)
	imgui.SetCursorScreenPos(v2(p.X+lh*1.6+sc(12), imgui.CursorScreenPos().Y-sc(4)))
	label("Lock and unlock your files with a password", uiMuted)
	gap(2)
}

// ---------- empty state ----------

func drawEmpty() {
	w := availW()
	h := sc(150)
	p := imgui.CursorScreenPos()
	c := giu.GetCanvas()
	dash, space := sc(8), sc(6)
	line := func(x1, y1, x2, y2 float32) {
		dx, dy := x2-x1, y2-y1
		l := float32(math.Hypot(float64(dx), float64(dy)))
		for d := float32(0); d < l; d += dash + space {
			e := d + dash
			if e > l {
				e = l
			}
			c.AddLine(pt(x1+dx*d/l, y1+dy*d/l), pt(x1+dx*e/l, y1+dy*e/l), uiAccent, sc(2))
		}
	}
	c.AddRectFilled(pt(p.X, p.Y), pt(p.X+w, p.Y+h), uiTint, sc(10), 0)
	line(p.X, p.Y, p.X+w, p.Y)
	line(p.X+w, p.Y, p.X+w, p.Y+h)
	line(p.X+w, p.Y+h, p.X, p.Y+h)
	line(p.X, p.Y+h, p.X, p.Y)

	icon := sc(46)
	drawLockIcon(c, p.X+w/2-icon/2, p.Y+sc(16), icon, uiAccent)
	t1 := "Drop your files or folders here"
	tw, _ := giu.CalcTextSize(t1)
	lh := imgui.TextLineHeight()
	c.AddText(pt(p.X+w/2-tw/2, p.Y+sc(16)+icon+sc(8)), uiText, t1)
	t2 := "to lock them with a password"
	tw2, _ := giu.CalcTextSize(t2)
	c.AddText(pt(p.X+w/2-tw2/2, p.Y+sc(16)+icon+sc(8)+lh+sc(4)), uiMuted, t2)
	gap(150)

	half := (w - sc(8)) / 2 / dpi
	giu.Row(
		giu.Button("Choose a file...").Size(half, 38).OnClick(func() {
			go func() {
				f, err := raised(dialog.File().Title("Choose a file to lock or open").Load)
				if f != "" && err == nil {
					onWindowDrop([]string{f})
				}
			}()
		}),
		giu.Button("Choose a folder...").Size(half, 38).OnClick(func() {
			go func() {
				f, err := raised(dialog.Directory().Title("Choose a folder to lock").Browse)
				if f != "" && err == nil {
					onWindowDrop([]string{f})
				}
			}()
		}),
	).Build()

	gap(4)
	label("To open a locked file, drop the file ending in .zee here instead.", uiMuted)
	gap(2)
	drawStatus()
}

// ---------- the form ----------

func drawForm() {
	busy := scanning
	giu.Style().SetDisabled(busy).To(giu.Custom(func() {
		imgui.PushStyleVarVec2(imgui.StyleVarCellPadding, v2(sc(16), sc(4)))
		flags := imgui.TableFlags_SizingStretchSame | imgui.TableFlags_NoSavedSettings | imgui.TableFlags_BordersInnerV | imgui.TableFlags_NoClip
		if imgui.BeginTable("##cols", 2, flags, v2(0, 0), 0) {
			imgui.TableNextRow(0, 0)
			imgui.TableNextColumn()
			filesStep()
			gap(2)
			if mode == "encrypt" {
				passwordStep(2)
				gap(2)
				extraLocksStep(3)
			} else {
				openStep(2)
			}
			imgui.TableNextColumn()
			if mode == "encrypt" {
				strengthStep(4)
			} else {
				protectedBox()
			}
			imgui.EndTable()
		}
		gap(4)
		moreOptions()
		gap(4)
		if imgui.BeginTable("##bottom", 2, imgui.TableFlags_SizingStretchSame|imgui.TableFlags_NoSavedSettings|imgui.TableFlags_NoClip, v2(0, 0), 0) {
			imgui.TableNextRow(0, 0)
			imgui.TableNextColumn()
			saveStep()
			imgui.TableNextColumn()
			startStep()
			imgui.EndTable()
		}
		imgui.PopStyleVarV(1)
		drawStatus()
	})).Build()
}

func filesStep() {
	cs := cardBegin()
	p := imgui.CursorScreenPos()
	icon := sc(40)
	c := giu.GetCanvas()
	c.AddRectFilled(pt(p.X, p.Y), pt(p.X+icon, p.Y+icon), uiTint, sc(8), 0)
	if mode == "decrypt" {
		drawLockIcon(c, p.X+icon*0.18, p.Y+icon*0.14, icon*0.64, uiAccent)
	} else {
		drawDocIcon(c, p.X+icon*0.12, p.Y+icon*0.12, icon*0.76, uiAccent)
	}

	btnW := sc(86)
	textX := p.X + icon + sc(12)
	maxW := cs.w - icon - sc(12) - btnW - sc(10)
	title := inputLabel
	sub := ""
	if len(onlyFiles) == 1 && len(onlyFolders) == 0 {
		title = filepath.Base(onlyFiles[0])
		sub = inputLabel
	} else if mode == "encrypt" {
		sub = "They will be packed into one locked file"
	}
	if mode == "decrypt" {
		sub = "Locked with ZeeCrypt. " + inputLabel
		if len(onlyFiles) == 1 {
			sub = inputLabel
		}
	}
	imgui.SetCursorScreenPos(v2(textX, p.Y))
	boldLabel(ellipsize(title, maxW), uiText)
	imgui.SetCursorScreenPos(v2(textX, imgui.CursorScreenPos().Y))
	label(ellipsize(sub, maxW), uiMuted)
	endY := imgui.CursorScreenPos().Y
	if endY < p.Y+icon+sc(4) {
		endY = p.Y + icon + sc(4)
	}
	imgui.SetCursorScreenPos(v2(p.X+cs.w-btnW, p.Y+(icon-sc(34))/2))
	giu.Style().SetDisabled((len(allFiles) == 0 && len(onlyFiles) == 0) || scanning).To(
		giu.Button("Remove").Size(btnW/dpi, 34).OnClick(resetUI),
	).Build()
	imgui.SetCursorScreenPos(v2(p.X, endY))
	giu.Dummy(0, 0).Build()
	cardEnd(cs, uiNone, uiLine, sc(1))
}

// ---------- password ----------

var strengthWords = []string{"Very easy to guess", "Weak", "Okay", "Strong", "Very strong"}
var strengthColors = []color.RGBA{
	{0xd3, 0x2f, 0x2f, 0xff}, {0xe0, 0x6c, 0x1b, 0xff}, {0xb2, 0x8a, 0x00, 0xff},
	{0x2e, 0x9a, 0x44, 0xff}, {0x1f, 0x7a, 0x34, 0xff},
}

func passwordStep(n int) {
	stepHeader(n, "Choose a password")
	if len(recipients()) > 0 {
		label("Optional. The people you chose in step "+strconv.Itoa(n+1)+" can open the file without it.", uiMuted)
	} else {
		label("You need this to open your files later. We cannot recover it.", uiMuted)
	}

	w := availW()
	btnW := sc(74)
	giu.Row(
		giu.InputText(&password).Flags(passwordState).Hint("Type a password").Size((w-btnW-sc(8))/dpi/dpi).OnChange(func() {
			passwordStrength = zxcvbn.PasswordStrength(password, nil).Score
			giu.Update()
		}),
		giu.Button(passwordStateLabel).Size(btnW/dpi, 0).OnClick(togglePasswordVisible),
	).Build()

	// strength bar
	p := imgui.CursorScreenPos()
	bh := sc(6)
	c := giu.GetCanvas()
	c.AddRectFilled(pt(p.X, p.Y), pt(p.X+w, p.Y+bh), color.RGBA{0xe0, 0xe3, 0xec, 0xff}, bh/2, 0)
	if password != "" {
		s := passwordStrength
		if s < 0 {
			s = 0
		}
		if s > 4 {
			s = 4
		}
		c.AddRectFilled(pt(p.X, p.Y), pt(p.X+w*float32(s+1)/5, p.Y+bh), strengthColors[s], bh/2, 0)
	}
	gap(6)
	if password != "" {
		s := passwordStrength
		note := strengthWords[s]
		if s < 3 {
			note += ". Four random words make a strong password."
		}
		label(note, strengthColors[s])
	}

	giu.Row(
		giu.Button("Make one for me").OnClick(suggestPassword),
		giu.Button("Copy").OnClick(func() {
			setSecretClipboard(password)
			giu.Update()
		}),
		giu.Button("Paste").OnClick(func() {
			tmp := giu.Context.GetPlatform().GetClipboard()
			password, cpassword = tmp, tmp
			passwordStrength = zxcvbn.PasswordStrength(password, nil).Score
			giu.Update()
		}),
		giu.Button("Options...").OnClick(func() {
			showPassgen = true
			modalId++
			giu.Update()
		}),
	).Build()

	giu.Style().SetDisabled(password == "").To(giu.Custom(func() {
		gap(2)
		label("Type it again to be sure", uiMuted)
		giu.InputText(&cpassword).Flags(passwordState).Hint("Same password again").Size(availW() / dpi / dpi).Build()
		if password != "" && cpassword != "" {
			if password == cpassword {
				label("The passwords match", strengthColors[3])
			} else {
				label("The passwords do not match yet", strengthColors[0])
			}
		}
	})).Build()
}

func togglePasswordVisible() {
	if passwordState == giu.InputTextFlagsPassword {
		passwordState = giu.InputTextFlagsNone
		passwordStateLabel = "Hide"
	} else {
		passwordState = giu.InputTextFlagsPassword
		passwordStateLabel = "Show"
	}
	giu.Update()
}

// suggestPassword makes a strong password in one click, shows it and copies
// it. The "Options..." button opens the full generator.
func suggestPassword() {
	passgenLength = 20
	passgenUpper, passgenLower, passgenNums, passgenSymbols = true, true, true, false
	password = genPassword()
	cpassword = password
	passwordStrength = zxcvbn.PasswordStrength(password, nil).Score
	passwordState = giu.InputTextFlagsNone
	passwordStateLabel = "Hide"
	setSecretClipboard(password)
	mainStatus = "Password made and copied. Keep it somewhere safe."
	mainStatusColor = GREEN
	giu.Update()
}

// ---------- step 3: extra locks (encrypting) ----------

func openKeysDialog() {
	showKeys = true
	modalId++
	giu.Update()
}

func extraLocksStep(n int) {
	stepHeader(n, "Add extra locks (optional)")

	if switchRow("##keyrow", "Also need my USB security key",
		"Like a house key for this file. Without the key, the password alone will not open it.",
		&useSecurityKey, true) {
		uiKeyDone = false
	}
	if useSecurityKey {
		securityKeyCard()
	}

	// people
	cs := cardBegin()
	boldLabel("Lock it for other people", uiText)
	imgui.SameLine()
	giu.Style().SetColor(giu.StyleColorText, uiMuted).To(giu.Label("Only they can open it. No password needed.")).Build()
	giu.Row(
		giu.Button("Choose people...").OnClick(openKeysDialog),
		giu.Button("What is a Sharing ID?").OnClick(openSharingHelp),
		giu.Style().SetColor(giu.StyleColorText, uiAccent).To(giu.Label(peopleSummary())),
	).Build()
	cardEnd(cs, uiNone, uiLine, sc(1))

	// keyfiles
	cs = cardBegin()
	boldLabel("Use a keyfile", uiText)
	imgui.SameLine()
	giu.Style().SetColor(giu.StyleColorText, uiMuted).To(giu.Label("A file that works like an extra password.")).Build()
	giu.Row(
		giu.Button("Choose...").OnClick(func() {
			showKeyfile = true
			modalId++
			giu.Update()
		}),
		giu.Button("Make one...").OnClick(createKeyfile),
		giu.Style().SetColor(giu.StyleColorText, uiAccent).To(giu.Label(keyfileLabel)),
	).Build()
	cardEnd(cs, uiNone, uiLine, sc(1))
}

func peopleSummary() string {
	l := publicKeysLabel()
	l = strings.TrimSuffix(l, ", security key")
	if l == "Security key" {
		return "Nobody chosen"
	}
	if l == "None" {
		return "Nobody chosen"
	}
	return l
}

func securityKeyCard() {
	if !uiKeyDone {
		uiKeyDone = true
		if err := fido2.Available(); err != nil {
			uiKeyErr = err.Error()
		} else {
			uiKeyErr = ""
		}
	}
	cs := cardBegin()
	boldLabel("How it works", uiText)
	if backupSecurityKey {
		label("When you press Lock, Windows asks for your main key first, then for your backup key. Each one asks you to plug it in, type its PIN and touch it, then to touch it a second time. Opening the file later asks for one key, once.", uiMuted)
	} else {
		label("When you press Lock, Windows asks you to do three things, then asks you to touch the key a second time. Opening the file later asks once.", uiMuted)
	}

	// three steps
	w := cs.w
	gp := sc(8)
	bw := (w - 2*gp) / 3
	p := imgui.CursorScreenPos()
	bh := sc(70)
	c := giu.GetCanvas()
	steps := [3][2]string{{"1", "Plug in your key"}, {"2", "Type its PIN"}, {"3", "Touch the key"}}
	for i, s := range steps {
		x := p.X + float32(i)*(bw+gp)
		c.AddRectFilled(pt(x, p.Y), pt(x+bw, p.Y+bh), uiPanel, sc(8), 0)
		c.AddCircleFilled(pt(x+bw/2, p.Y+sc(20)), sc(13), uiAccent)
		drawCenteredDigit(c, x+bw/2, p.Y+sc(20), s[0], uiWhite)
		t := ellipsize(s[1], bw-sc(8))
		tw2, _ := giu.CalcTextSize(t)
		c.AddText(pt(x+bw/2-tw2/2, p.Y+sc(42)), uiText, t)
	}
	gap(70)

	if uiKeyErr != "" {
		label("Security keys are not available on this computer: "+uiKeyErr, strengthColors[0])
	} else {
		label("This computer can use security keys (YubiKey, Google Titan, SoloKey and other FIDO2 keys).", strengthColors[4])
	}
	giu.Checkbox("Add a backup security key (recommended)", &backupSecurityKey).Build()
	if backupSecurityKey {
		label("Either key, with your password, opens the file. Keep the backup somewhere safe, apart from the main key. It also needs your password, so type one in step 2.", uiWarn)
	} else {
		label("If you lose this key, the file can never be opened. It also needs your password, so type one in step 2.", strengthColors[0])
	}
	cardEnd(cs, uiTint, uiAccent, sc(2))
}

// ---------- step 4: how strong (encrypting) ----------

type levelInfo struct {
	name, tag, desc string
	bars            int
}

var levelInfos = []levelInfo{
	{"Standard", "Recommended", "Safe for everyday files, even against well-funded attackers. Quick to lock and open.", 2},
	{"Extra strong", "", "Two ciphers stacked and a slower password check. If one were broken, the other still protects you.", 3},
	{"Maximum", "Future-proof", "Everything in Extra strong. Anyone you lock for must also use the newest methods (ML-KEM-1024 + FrodoKEM-640), so older Sharing IDs need an upgrade.", 4},
	{"Government (CNSA 2.0)", "Algorithms only", "Uses only the algorithms in the US NSA's CNSA 2.0 list: AES-256, SHA-384, ML-KEM-1024 and ML-DSA-87. This is not a certified or approved product. Needs ZeeCrypt 4.2 or newer to open. Passwords use PBKDF2, which is easier to crack than the usual check, so use a long one. People you lock for need CNSA keys (Choose people, More). No security key and no hidden-file mode.", 3},
}

func strengthStep(n int) {
	stepHeader(n, "How strong should the lock be?")
	for i, l := range levelInfos {
		cs := cardBegin()
		ty := imgui.CursorScreenPos()
		boldLabel(l.name, uiText)
		if l.tag != "" {
			nw, _ := giu.CalcTextSize(l.name)
			tw, th := giu.CalcTextSize(l.tag)
			c := giu.GetCanvas()
			x := ty.X + nw + sc(10)
			c.AddRectFilled(pt(x, ty.Y), pt(x+tw+sc(14), ty.Y+th+sc(2)), color.RGBA{0xdc, 0xf3, 0xe6, 0xff}, sc(10), 0)
			c.AddText(pt(x+sc(7), ty.Y+sc(1)), color.RGBA{0x16, 0x79, 0x4a, 0xff}, l.tag)
		}
		// strength bars
		c := giu.GetCanvas()
		bw, bh, bg := sc(16), sc(7), sc(3)
		for b := 0; b < 4; b++ {
			x := ty.X + cs.w - float32(4-b)*(bw+bg) + bg
			col := uiLine
			if b < l.bars {
				col = strengthColors[4]
			}
			c.AddRectFilled(pt(x, ty.Y+sc(8)), pt(x+bw, ty.Y+sc(8)+bh), col, sc(3), 0)
		}
		label(l.desc, uiMuted)
		if i == 2 && len(recipients()) == 0 {
			label("With only a password, this is the same as Extra strong.", uiFaint)
		}
		if clicked, _ := cardEndClickable(cs, "##level"+strconv.Itoa(i), uiLevel == i); clicked {
			uiLevel = i
			paranoid = i == 1 || i == 2
			cnsaMode = i == cnsaLevel
		}
	}
	gap(2)
	summaryBox()
}

// protectionRows lists what will protect the file being locked
func protectionRows() [][2]string {
	if cnsaMode {
		return cnsaProtectionRows()
	}
	var rows [][2]string
	rows = append(rows, [2]string{"Level", levelName(uiLevel)})
	if paranoid {
		rows = append(rows, [2]string{"Cipher", "XChaCha20 + Serpent, stacked"})
	} else {
		rows = append(rows, [2]string{"Cipher", "XChaCha20 (256-bit)"})
	}

	hasPW := password != "" || len(keyfiles) > 0
	if hasPW {
		pass := "Argon2id, 4 passes, 1 GiB"
		if paranoid {
			pass = "Argon2id, 8 passes, 1 GiB"
		}
		rows = append(rows, [2]string{"Password check", pass})
	}

	var opens []string
	if hasPW {
		s := "Password"
		if password == "" {
			s = "Keyfiles"
		} else if len(keyfiles) > 0 {
			s = "Password + keyfiles"
		}
		if useSecurityKey {
			s += " + security key"
		}
		opens = append(opens, s)
	}
	if n := len(recipients()); n > 0 {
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

	if paranoid {
		rows = append(rows, [2]string{"Tamper check", "HMAC-SHA3 on every 1 MiB block"})
	} else {
		rows = append(rows, [2]string{"Tamper check", "BLAKE2b on every 1 MiB block"})
	}

	if rs := recipients(); len(rs) > 0 {
		up := 0
		for _, k := range rs {
			if k.Upgraded() {
				up++
			}
		}
		switch {
		case up == len(rs):
			rows = append(rows, [2]string{"Locking for people", "X25519 + ML-KEM-1024 + FrodoKEM-640"})
		case up == 0:
			rows = append(rows, [2]string{"Locking for people", "X25519 + ML-KEM-768 (older Sharing ID)"})
		default:
			rows = append(rows, [2]string{"Locking for people", "Strongest each person's ID supports"})
		}
		if signVolumes && identity != nil {
			if identity.Upgraded() {
				rows = append(rows, [2]string{"Signed by you", "Ed25519 + SLH-DSA"})
			} else {
				rows = append(rows, [2]string{"Signed by you", "Ed25519"})
			}
		}
	}
	if reedsolo {
		rows = append(rows, [2]string{"Repair data", "Included"})
	}
	if deniability {
		rows = append(rows, [2]string{"Hidden file", "Looks like random data"})
	}
	return rows
}

func levelName(l int) string {
	switch l {
	case 1:
		return "Extra strong"
	case 2:
		return "Maximum (Future-proof)"
	case cnsaLevel:
		return "Government (CNSA 2.0)"
	}
	return "Standard"
}

func summaryBox() {
	cs := cardBegin()
	boldLabel("What protects this file", uiText)
	drawRows(protectionRows())
	switch {
	case password != "" && passwordStrength < 2:
		label("Your password is weak. It is now the easiest thing to attack.", strengthColors[1])
	case cnsaMode:
		if msg := cnsaProblem(); msg != "" {
			label(msg, strengthColors[1])
		} else {
			label("Uses the CNSA 2.0 algorithms only. Not a certified product.", strengthColors[4])
		}
	case uiLevel == 2:
		label("Maximum. Everything in Extra strong, plus quantum-resistant methods required for everyone you lock for.", strengthColors[4])
	case uiLevel == 1:
		label("Very strong. Two independent locks.", strengthColors[4])
	default:
		label("Strong. Safe against all known attacks with a good password.", strengthColors[4])
	}
	cardEnd(cs, uiPanelTint, uiLine, sc(1))
}

func drawRows(rows [][2]string) {
	lw := float32(0)
	for _, r := range rows {
		if w, _ := giu.CalcTextSize(r[0]); w > lw {
			lw = w
		}
	}
	lw += sc(14)
	for _, r := range rows {
		p := imgui.CursorScreenPos()
		giu.Style().SetColor(giu.StyleColorText, uiMuted).To(giu.Label(r[0])).Build()
		imgui.SetCursorScreenPos(v2(p.X+lw, p.Y))
		label(r[1], uiText)
	}
}

// ---------- decrypting ----------

func needsPassword() bool {
	return volumeHasPassword || volumeHasFIDO2 || !volumeHasRecipients
}

func openStep(n int) {
	stepHeader(n, "To open it, you need:")
	if needsPassword() {
		cs := cardBegin()
		boldLabel("Your password", uiText)
		label("The one you chose when you locked the file.", uiMuted)
		w := availW()
		btnW := sc(74)
		giu.Row(
			giu.InputText(&password).Flags(passwordState).Hint("Type your password").Size((w-btnW-sc(8))/dpi/dpi),
			giu.Button(passwordStateLabel).Size(btnW/dpi, 0).OnClick(togglePasswordVisible),
		).Build()
		giu.Button("Paste").OnClick(func() {
			password = giu.Context.GetPlatform().GetClipboard()
			giu.Update()
		}).Build()
		cardEnd(cs, uiNone, uiLine, sc(1))
	}
	if volumeHasFIDO2 {
		cs := cardBegin()
		boldLabel("Your USB security key", uiText)
		if volumeFIDO2Keys > 1 {
			label("This file opens with either of "+strconv.Itoa(volumeFIDO2Keys)+" security keys. When you press Open, Windows asks you to plug one in, type its PIN and touch it.", uiMuted)
		} else {
			label("When you press Open, Windows asks you to plug it in, type its PIN and touch it.", uiMuted)
		}
		cardEnd(cs, uiNone, uiLine, sc(1))
	}
	if volumeHasRecipients {
		cs := cardBegin()
		boldLabel("Your Sharing ID file", uiText)
		if volumeHasPassword {
			label("Optional: it can open this file instead of the password.", uiMuted)
		} else {
			label("This file was locked for specific people. Open your Sharing ID to unlock it.", uiMuted)
		}
		status := "Not opened yet"
		if identity != nil {
			status = "Opened"
		}
		giu.Row(
			giu.Button("Open my Sharing ID...").OnClick(openKeysDialog),
			giu.Style().SetColor(giu.StyleColorText, uiAccent).To(giu.Label(status)),
		).Build()
		cardEnd(cs, uiNone, uiLine, sc(1))
	}
	if keyfile {
		cs := cardBegin()
		boldLabel("Your keyfiles", uiText)
		label("This file also needs the keyfiles it was locked with.", uiMuted)
		giu.Row(
			giu.Button("Choose keyfiles...").OnClick(func() {
				showKeyfile = true
				modalId++
				giu.Update()
			}),
			giu.Style().SetColor(giu.StyleColorText, uiAccent).To(giu.Label(keyfileLabel)),
		).Build()
		cardEnd(cs, uiNone, uiLine, sc(1))
	}
	if deniability && volumeFormat == "" {
		label("This file hides what it is. Enter the password it was locked with.", uiMuted)
	}
}

func protectedBox() {
	cs := cardBegin()
	boldLabel("How it was protected", uiText)
	var rows [][2]string
	switch {
	case volumeFormat == "":
		rows = [][2]string{{"Details", "Hidden until it is opened"}}
	default:
		if volumeParanoid {
			rows = append(rows,
				[2]string{"Level", "Extra strong or higher"},
				[2]string{"Cipher", "XChaCha20 + Serpent, stacked"})
		} else {
			rows = append(rows,
				[2]string{"Level", "Standard"},
				[2]string{"Cipher", "XChaCha20 (256-bit)"})
		}
		switch {
		case strings.HasPrefix(volumeFormat, "v3"):
			rows = append(rows, [2]string{"Format", "Current"})
		default:
			rows = append(rows, [2]string{"Format", "Older format (" + volumeFormat + ")"})
		}
		if volumeRS {
			rows = append(rows, [2]string{"Repair data", "Included"})
		}
		if volumeSigned {
			rows = append(rows, [2]string{"Signed", "Yes, checked after it opens"})
		}
	}
	drawRows(rows)
	cardEnd(cs, uiPanelTint, uiLine, sc(1))

	if comments != "" {
		cs := cardBegin()
		label("Note left with the file", uiMuted)
		label(comments, uiText)
		cardEnd(cs, uiNone, uiLine, sc(1))
	}
}

// ---------- more options ----------

func moreOptions() {
	// header
	cs := cardBegin()
	p := imgui.CursorScreenPos()
	boldLabel("More options", uiText)
	end := imgui.CursorScreenPos()
	c := giu.GetCanvas()
	ax, ay := p.X+cs.w-sc(14), p.Y+imgui.TextLineHeight()/2
	if uiMore {
		c.AddTriangleFilled(pt(ax-sc(6), ay+sc(3)), pt(ax+sc(6), ay+sc(3)), pt(ax, ay-sc(4)), uiMuted)
	} else {
		c.AddTriangleFilled(pt(ax-sc(6), ay-sc(3)), pt(ax+sc(6), ay-sc(3)), pt(ax, ay+sc(4)), uiMuted)
	}
	_ = end
	if clicked, _ := cardEndClickable(cs, "##more", false); clicked {
		uiMore = !uiMore
	}
	if !uiMore {
		return
	}

	flags := imgui.TableFlags_SizingStretchSame | imgui.TableFlags_NoSavedSettings | imgui.TableFlags_NoClip
	if !imgui.BeginTable("##more", 2, flags, v2(0, 0), 0) {
		return
	}
	defer imgui.EndTable()
	cell := 0
	next := func() {
		if cell%2 == 0 {
			imgui.TableNextRow(0, 0)
		}
		imgui.TableNextColumn()
		cell++
	}

	if mode == "encrypt" {
		next()
		switchRow("##rs", "Repair damage later",
			"Adds a little extra data so the file can still open if a few bytes get damaged, like on an old USB stick.", &reedsolo, true)
		next()
		switchRow("##del", "Delete the original after locking",
			"The original files are permanently removed once the locked copy is made.", &delete, true)

		next()
		cs := cardBegin()
		boldLabel("Make the locked file smaller", uiText)
		label("Packs the files into a compressed archive first.", uiMuted)
		giu.Style().SetDisabled(recursively).To(
			giu.Combo("##compress", compressLevels[compressLevel], compressLevels, &compressLevel).Size(availW()/dpi).OnChange(func() {
				setCompression(compressLevel)
			}),
		).Build()
		cardEnd(cs, uiNone, uiLine, sc(1))

		next()
		switchRow("##split", "Cut it into smaller pieces",
			"Useful for email or small drives. You choose the size of each piece.", &split, true)
		if split {
			cs := cardBegin()
			label("Size of each piece", uiMuted)
			giu.Row(
				giu.InputText(&splitSize).Size(120 / dpi).Flags(2).Hint("e.g. 100"),
				giu.Combo("##splitter", splitUnits[splitSelected], splitUnits, &splitSelected).Size(90),
			).Build()
			cardEnd(cs, uiPanelTint, uiLine, sc(1))
		}

		next()
		switchRow("##recursive", "Lock each file separately",
			"Locks every file on its own instead of making one big locked file. Only for several files or folders.", &recursively,
			len(allFiles) > 1 || len(onlyFolders) > 0)
		if recursively && compress {
			setCompression(0)
		}

		next()
		switchRow("##deny", "Hide that this is a ZeeCrypt file",
			"Makes the file look like random data. Needs a password and cannot be used when locking for other people. Most people do not need this.", &deniability, true)

		next()
		cs = cardBegin()
		boldLabel("Add a note", uiText)
		label("Anyone can read the note without the password.", uiMuted)
		if deniability {
			comments = ""
		}
		giu.Style().SetDisabled(deniability).To(
			giu.InputText(&comments).Hint("For example: sent on 2 December").Size(availW()/dpi/dpi),
		).Build()
		cardEnd(cs, uiNone, uiLine, sc(1))
	} else {
		next()
		switchRow("##force", "Open it even if it looks damaged",
			"Skips safety checks to recover what it can. Only use this if opening normally fails.", &keep, !deniability)
		next()
		switchRow("##del", "Delete the locked file after opening",
			"Removes the locked copy once the file has opened successfully.", &delete, true)
		next()
		if switchRow("##unzip", "Unpack the zip after opening",
			"If the file is a bundle of files, unpack it. This may replace files with the same names.", &autoUnzip, isArchiveVolume(inputFile)) && !autoUnzip {
			sameLevel = false
		}
		next()
		switchRow("##same", "Put unpacked files next to the locked file",
			"Instead of making a new folder for them.", &sameLevel, autoUnzip)
	}
}

// ---------- save, start, status ----------

func saveStep() {
	if recursively {
		return
	}
	w := availW()
	bw := sc(100)
	lw, _ := giu.CalcTextSize("Save as")
	name := ""
	if outputFile != "" {
		name = filepath.Base(outputFile)
		if split {
			name += ".*"
		}
	}
	giu.Row(
		giu.Style().SetColor(giu.StyleColorText, uiMuted).To(giu.Label("Save as")),
		giu.Style().SetDisabled(true).To(
			giu.InputText(&name).Size((w-lw-bw-sc(16))/dpi/dpi).Flags(16384),
		),
		giu.Button("Change...").Size(bw/dpi, 0).OnClick(changeOutput),
	).Build()
}

func startStep() {
	text := "Open my file"
	if mode == "encrypt" {
		text = "Lock my file"
		if len(allFiles) > 1 || len(onlyFolders) > 0 {
			text = "Lock my files"
		}
		if recursively {
			text = "Lock each file"
		}
	}
	disabled := !hasCredentials() || (mode == "encrypt" && password != cpassword)
	primaryButton(text, disabled, onClickStartButton)
	if disabled {
		if mode == "encrypt" && password != cpassword {
			label("Type the same password in both boxes to continue.", uiMuted)
		} else if mode == "encrypt" {
			label("Choose a password, or choose people to lock it for.", uiMuted)
		} else {
			label("Enter what is needed to open it.", uiMuted)
		}
	}
}

func drawStatus() {
	if mainStatus != "Ready" {
		label(mainStatus, mainStatusColor)
		return
	}
	if requiredFreeSpace > 0 {
		multiplier := 1
		if usesArchive() {
			multiplier++
		}
		if deniability {
			multiplier++
		}
		if split {
			multiplier++
		}
		if recombine {
			multiplier++
		}
		if autoUnzip {
			multiplier++
		}
		label("Ready. Make sure you have at least "+sizeify(requiredFreeSpace*int64(multiplier))+" of free disk space.", uiMuted)
		return
	}
	label("Ready", uiMuted)
}

func drawFooter() {
	text := version
	col := uiMuted
	switch {
	case updateApplying:
		text = "Updating..."
	case updateChecking:
		text = "Checking for updates..."
	case updateAvailable:
		text = "Update available: " + updateVersion
		col = GREEN
	case updateError != "":
		text = updateError
		col = RED
	}
	gap(2)
	w, _ := giu.CalcTextSize(text)
	aw := availW()
	p := imgui.CursorScreenPos()
	imgui.SetCursorScreenPos(v2(p.X+aw-w-sc(2), p.Y))
	giu.Style().SetColor(giu.StyleColorText, col).To(
		giu.Selectable(text).OnClick(func() {
			if updateChecking || updateApplying {
				return
			}
			if updateAvailable {
				showUpdate = true
				modalId++
				giu.Update()
			} else {
				checkForUpdates()
			}
		}),
	).Build()
}

// ---------- actions moved out of the old window ----------

func createKeyfile() {
	f := dialog.File().Title("Choose where to save the keyfile")
	f.SetStartDir(func() string {
		if len(onlyFiles) > 0 {
			return filepath.Dir(onlyFiles[0])
		}
		return filepath.Dir(onlyFolders[0])
	}())
	f.SetInitFilename("keyfile-" + strconv.Itoa(int(time.Now().Unix())) + ".bin")
	file, err := raised(f.Save)
	if file == "" || err != nil {
		return
	}

	fout, err := os.Create(file)
	if err != nil {
		mainStatus = "Failed to create keyfile"
		mainStatusColor = RED
		giu.Update()
		return
	}
	data := make([]byte, 32)
	if n, err := rand.Read(data); err != nil || n != 32 {
		panic(errors.New("fatal crypto/rand error"))
	}
	n, errW := fout.Write(data)
	errC := fout.Close()
	if errW != nil || errC != nil || n != 32 {
		os.Remove(file) // a short keyfile would be weaker than intended
		mainStatus = "Failed to write keyfile"
		mainStatusColor = RED
		giu.Update()
		return
	}
	mainStatus = "Ready"
	mainStatusColor = NEUTRAL
	giu.Update()
}

func changeOutput() {
	f := dialog.File().Title("Choose where to save the output. Don't include extensions")
	f.SetStartDir(func() string {
		if len(onlyFiles) > 0 {
			return filepath.Dir(onlyFiles[0])
		}
		return filepath.Dir(onlyFolders[0])
	}())

	// Prefill the filename
	tmp := strings.TrimSuffix(filepath.Base(outputFile), volumeExt)
	f.SetInitFilename(strings.TrimSuffix(tmp, filepath.Ext(tmp)))
	if mode == "encrypt" && usesArchive() {
		f.SetInitFilename("encrypted-" + strconv.Itoa(int(time.Now().Unix())))
	}

	file, err := raised(f.Save)
	if file == "" || err != nil {
		return
	}
	outputFile = outputNameFromDialog(file)
	mainStatus = "Ready"
	mainStatusColor = NEUTRAL
	giu.Update()
}

// ---------- pop-up windows ----------

// modalWidth keeps a pop-up from collapsing around wrapped text
func modalWidth(w float32) { giu.Dummy(w, 0).Build() }

func uiModals() {
	uiMainPos, uiMainW = imgui.WindowPos(), imgui.WindowWidth() // for centring pop-ups in the main window
	if showPassgen {
		giu.PopupModal("Make a password:##"+strconv.Itoa(modalId)).Flags(6).Layout(
			giu.Custom(func() { modalWidth(330) }),
			giu.Row(
				giu.Label("Length:"),
				giu.SliderInt(&passgenLength, 12, 64).Size(giu.Auto),
			),
			giu.Checkbox("Capital letters", &passgenUpper),
			giu.Checkbox("Small letters", &passgenLower),
			giu.Checkbox("Numbers", &passgenNums),
			giu.Checkbox("Symbols", &passgenSymbols),
			giu.Checkbox("Copy it to my clipboard", &passgenCopy),
			giu.Row(
				giu.Button("Cancel").Size(100, 0).OnClick(func() {
					giu.CloseCurrentPopup()
					showPassgen = false
				}),
				giu.Style().SetDisabled(!(passgenUpper || passgenLower || passgenNums || passgenSymbols)).To(
					giu.Button("Make password").Size(150, 0).OnClick(func() {
						password = genPassword()
						cpassword = password
						passwordStrength = zxcvbn.PasswordStrength(password, nil).Score
						passwordState = giu.InputTextFlagsNone
						passwordStateLabel = "Hide"
						giu.CloseCurrentPopup()
						showPassgen = false
					}),
				),
			),
		).Build()
		giu.OpenPopup("Make a password:##" + strconv.Itoa(modalId))
		giu.Update()
	}

	if showKeyfile {
		giu.PopupModal("Keyfiles:##"+strconv.Itoa(modalId)).Flags(70).Layout(
			giu.Custom(func() { modalWidth(330) }),
			giu.Label("Drag your keyfiles into this window").Wrapped(true),
			giu.Custom(func() {
				if mode != "decrypt" {
					giu.Checkbox("They must be used in this order", &keyfileOrdered).Build()
				} else if keyfileOrdered {
					giu.Label("They must be used in the right order").Build()
				}
			}),
			giu.Custom(func() {
				if len(keyfiles) > 0 {
					giu.Separator().Build()
				}
				for _, i := range keyfiles {
					giu.Label(filepath.Base(i)).Build()
				}
			}),
			giu.Row(
				giu.Button("Remove all").Size(110, 0).OnClick(func() {
					keyfiles = nil
					if keyfile {
						keyfileLabel = "Keyfiles required"
					} else {
						keyfileLabel = "None selected"
					}
					modalId++
					giu.Update()
				}),
				giu.Button("Done").Size(100, 0).OnClick(func() {
					giu.CloseCurrentPopup()
					showKeyfile = false
				}),
			),
		).Build()
		giu.OpenPopup("Keyfiles:##" + strconv.Itoa(modalId))
		giu.Update()
	}

	if showOverwrite {
		giu.PopupModal("Replace the file?##"+strconv.Itoa(modalId)).Flags(6).Layout(
			giu.Custom(func() { modalWidth(330) }),
			giu.Label("A file with this name already exists. Replace it?").Wrapped(true),
			giu.Row(
				giu.Button("Keep it").Size(100, 0).OnClick(func() {
					giu.CloseCurrentPopup()
					showOverwrite = false
				}),
				giu.Button("Replace it").Size(110, 0).OnClick(func() {
					giu.CloseCurrentPopup()
					showOverwrite = false

					showProgress = true
					fastDecode = true
					canCancel = true
					modalId++
					giu.Update()
					go func() {
						work(false)
						working = false
						showProgress = false
						giu.Update()
					}()
				}),
			),
		).Build()
		giu.OpenPopup("Replace the file?##" + strconv.Itoa(modalId))
		giu.Update()
	}

	keysModal().Build()
	if !showKeys { // inside the Sharing ID window it is built there
		sharingHelpModal().Build()
	}

	if showProgress {
		giu.PopupModal("Working...##"+strconv.Itoa(modalId)).Flags(6|1<<0).Layout(
			giu.Custom(func() { modalWidth(330) }),
			giu.Row(
				giu.ProgressBar(progress).Size(230, 0).Overlay(progressInfo),
				giu.Style().SetDisabled(!canCancel).To(
					giu.Button(func() string {
						if working {
							return "Cancel"
						}
						return "..."
					}()).Size(80, 0).OnClick(func() {
						working = false
						canCancel = false
					}),
				),
			),
			giu.Label(popupStatus).Wrapped(true),
		).Build()
		giu.OpenPopup("Working...##" + strconv.Itoa(modalId))
		giu.Update()
	}

	if showUpdate {
		giu.PopupModal("Update available:##"+strconv.Itoa(modalId)).Flags(6).Layout(
			giu.Custom(func() { modalWidth(330) }),
			giu.Label("ZeeCrypt "+updateVersion+" is available (you have "+version+")").Wrapped(true),
			giu.Dummy(0, 4),
			giu.InputTextMultiline(&updateNotes).Flags(giu.InputTextFlagsReadOnly).Size(320, 150),
			giu.Dummy(0, 4),
			giu.Custom(func() {
				if updateError != "" {
					giu.Style().SetColor(giu.StyleColorText, RED).To(
						giu.Label(updateError).Wrapped(true),
					).Build()
				}
			}),
			giu.Style().SetDisabled(updateApplying).To(
				giu.Row(
					giu.Button("Later").Size(100, 0).OnClick(func() {
						giu.CloseCurrentPopup()
						showUpdate = false
					}),
					giu.Button(func() string {
						if updateApplying {
							return "Updating..."
						}
						return "Update now"
					}()).Size(160, 0).OnClick(applyUpdate),
				),
			),
		).Build()
		giu.OpenPopup("Update available:##" + strconv.Itoa(modalId))
		giu.Update()
	}
}
