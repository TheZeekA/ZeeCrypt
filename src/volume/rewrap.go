package volume

// Re-wrapping: moving an existing volume to new recipients or suites without
// re-encrypting its data.
//
// Possible because the data is encrypted under a random file key that the
// header stanzas merely wrap. Re-wrapping opens the volume with credentials
// that work today, wraps the same file key for the new recipients, writes a
// new header (new MAC) and copies the encrypted chunks unchanged. Keys derive
// from the file key and the header's HKDF salt, both kept, so the chunks stay
// valid.
//
// Limits:
//   - A sender signature covers the header MAC, which covers every stanza, so
//     it can't survive: the new volume is unsigned (RewrapResult.SignatureDropped).
//   - It does not check the data chunks; open the volume to do that.
//   - It does not protect copies of the old volume that someone already holds:
//     whoever could open those still can.
//   - Deniable volumes have no readable header and can't be re-wrapped.

import (
	"errors"
	"io"
)

// RewrapOptions configures Rewrap
type RewrapOptions struct {
	// Cancelled is polled while copying
	Cancelled func() bool
}

// RewrapResult describes a re-wrapped volume
type RewrapResult struct {
	// SignatureDropped: the original was signed, and the new header can't
	// carry that signature
	SignatureDropped bool
	// Version is the new volume's format version
	Version string
}

// Rewrap writes a copy of the v3 volume in r to w, readable by 'recipients'
// instead of whoever could open it before. 'ids' must open the original.
func Rewrap(w io.Writer, r io.Reader, ids []Identity, recipients []Recipient, opts RewrapOptions) (RewrapResult, error) {
	var res RewrapResult
	if len(recipients) == 0 {
		return res, errors.New("no recipients")
	}
	h, fileKey, k, err := unlockKey(r, ids, false)
	if err != nil {
		return res, err
	}
	flags := h.Flags
	res.SignatureDropped = flags.Signed
	flags.Signed, flags.HybridSig = false, false

	stanzas := make([]Stanza, 0, len(recipients))
	for _, rc := range recipients {
		s, err := rc.Wrap(fileKey, flags)
		if err != nil {
			return res, err
		}
		stanzas = append(stanzas, s)
	}
	if err := checkModeStanzas(flags.CNSA, stanzas); err != nil {
		return res, errors.New("the new recipients don't match the volume's mode (CNSA 2.0 or standard)")
	}
	res.Version = formatVersion(flags, stanzas)
	if _, err := writeHeader(w, res.Version, h.Comments, flags, h.HKDFSalt, stanzas, k); err != nil {
		return res, err
	}
	// What's left in r is the data chunks: ReadHeader consumed everything
	// before them, including any signature block
	buf := make([]byte, 256<<10)
	for {
		if opts.Cancelled != nil && opts.Cancelled() {
			return res, ErrCancelled
		}
		n, err := r.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return res, werr
			}
		}
		if err == io.EOF {
			return res, nil
		}
		if err != nil {
			return res, err
		}
	}
}
