package main

// Native file and folder pickers are created without an owner window by the
// dialog library, so Windows can open them behind ZeeCrypt. raised() runs a
// picker and, while it is open, brings the dialog to the front once.

import (
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procFindWindowExW   = user32.NewProc("FindWindowExW")
	procIsWindowVisible = user32.NewProc("IsWindowVisible")
	procSetWindowPos    = user32.NewProc("SetWindowPos")
)

// raised runs fn (which opens a native dialog and waits for it) and makes
// sure the dialog is shown in front of the main window
func raised(fn func() (string, error)) (string, error) {
	done := make(chan struct{})
	go func() {
		pid := windows.GetCurrentProcessId()
		seen := map[uintptr]bool{}
		t := time.NewTicker(60 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				raiseOwnDialogs(pid, seen)
			}
		}
	}()
	defer close(done)
	return fn()
}

// raiseOwnDialogs raises every visible standard dialog window ("#32770",
// which both the file and the folder pickers use) that belongs to this
// process and has not been raised yet
func raiseOwnDialogs(pid uint32, seen map[uintptr]bool) {
	class, err := syscall.UTF16PtrFromString("#32770")
	if err != nil {
		return
	}
	var prev uintptr
	for {
		h, _, _ := procFindWindowExW.Call(0, prev, uintptr(unsafe.Pointer(class)), 0)
		if h == 0 {
			return
		}
		prev = h
		var owner uint32
		procGetWindowThreadProcessId.Call(h, uintptr(unsafe.Pointer(&owner)))
		if owner != pid || seen[h] {
			continue
		}
		if visible, _, _ := procIsWindowVisible.Call(h); visible == 0 {
			continue
		}
		seen[h] = true
		const swpNoSize, swpNoMove, swpShowWindow = 0x1, 0x2, 0x40
		const hwndTop = 0
		procSetWindowPos.Call(h, hwndTop, 0, 0, 0, 0, swpNoSize|swpNoMove|swpShowWindow)
		procSetForegroundWindow.Call(h)
	}
}
