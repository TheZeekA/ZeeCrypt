// zeecrypt-sign creates the release signing keys, signs release files, and
// lets anyone verify a download.
//
//	go run ./cmd/zeecrypt-sign keygen release.key
//	    Writes a new Ed25519 private key to release.key and prints the public
//	    key. Put the public key in releasePublicKey (src/ZeeCrypt.go).
//
//	go run ./cmd/zeecrypt-sign keygen-slhdsa release-slhdsa.key
//	    Writes a new SLH-DSA-SHAKE-192s private key and prints the public key.
//	    Generate it OFFLINE and keep it, with a backup, off GitHub and out of
//	    CI. Put the public key in releaseSLHDSAKey (src/ZeeCrypt.go).
//
//	ZEECRYPT_SIGNING_KEY=... [ZEECRYPT_SLHDSA_KEY=... | ZEECRYPT_SLHDSA_KEY_FILE=path] \
//	    go run ./cmd/zeecrypt-sign sign <version> <file>...
//	    Writes <file>.sig next to each file. With an SLH-DSA key it writes a
//	    v2 file carrying both signatures (what an updater that embeds the
//	    SLH-DSA key requires); without one, a v1 Ed25519-only file. The first
//	    release that embeds the SLH-DSA key is signed WITHOUT it, because the
//	    builds updating to it can't check an SLH-DSA signature yet.
//
//	go run ./cmd/zeecrypt-sign verify <public key> <version> <file> [<SLH-DSA public key>]
//	    Checks <file> against <file>.sig. With the SLH-DSA public key, only a
//	    v2 file with both valid signatures passes.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"ZeeCrypt/internal/releasesig"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		if len(os.Args) != 3 {
			usage()
		}
		err = keygen(os.Args[2])
	case "keygen-slhdsa":
		if len(os.Args) != 3 {
			usage()
		}
		err = keygenSLH(os.Args[2])
	case "sign":
		if len(os.Args) < 4 {
			usage()
		}
		err = sign(os.Args[2], os.Args[3:])
	case "verify":
		if len(os.Args) != 5 && len(os.Args) != 6 {
			usage()
		}
		slhPub := ""
		if len(os.Args) == 6 {
			slhPub = os.Args[5]
		}
		err = verify(os.Args[2], os.Args[3], os.Args[4], slhPub)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: zeecrypt-sign keygen <private key file>")
	fmt.Fprintln(os.Stderr, "       zeecrypt-sign keygen-slhdsa <private key file>")
	fmt.Fprintln(os.Stderr, "       zeecrypt-sign sign <version> <file>...   (keys in ZEECRYPT_SIGNING_KEY and optionally")
	fmt.Fprintln(os.Stderr, "                                                 ZEECRYPT_SLHDSA_KEY or ZEECRYPT_SLHDSA_KEY_FILE)")
	fmt.Fprintln(os.Stderr, "       zeecrypt-sign verify <public key> <version> <file> [<SLH-DSA public key>]")
	os.Exit(2)
}

func writeSecret(path, content string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(f, content); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func keygen(path string) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := writeSecret(path, base64.StdEncoding.EncodeToString(priv.Seed())); err != nil {
		return err
	}
	fmt.Println("Public key:", base64.StdEncoding.EncodeToString(pub))
	return nil
}

func keygenSLH(path string) error {
	pub, priv, err := releasesig.GenerateSLHKey()
	if err != nil {
		return err
	}
	if err := writeSecret(path, priv); err != nil {
		return err
	}
	fmt.Println("SLH-DSA public key:", pub)
	fmt.Println("Keep", path, "offline and make a backup: losing it strands every user on the last signed version.")
	return nil
}

func hashFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

// slhKeyFromEnv returns the SLH-DSA key text if one is configured
func slhKeyFromEnv() (string, error) {
	if v := os.Getenv("ZEECRYPT_SLHDSA_KEY"); v != "" {
		return v, nil
	}
	if p := os.Getenv("ZEECRYPT_SLHDSA_KEY_FILE"); p != "" {
		b, err := os.ReadFile(p)
		return string(b), err
	}
	return "", nil
}

func sign(version string, files []string) error {
	priv, err := releasesig.ParsePrivateKey(os.Getenv("ZEECRYPT_SIGNING_KEY"))
	if err != nil {
		return fmt.Errorf("ZEECRYPT_SIGNING_KEY: %w", err)
	}
	slhText, err := slhKeyFromEnv()
	if err != nil {
		return err
	}
	for _, path := range files {
		sum, err := hashFile(path)
		if err != nil {
			return err
		}
		var sig []byte
		if strings.TrimSpace(slhText) == "" {
			sig = releasesig.Sign(priv, filepath.Base(path), version, sum)
		} else {
			slh, err := releasesig.ParseSLHPrivateKey(slhText)
			if err != nil {
				return err
			}
			if sig, err = releasesig.SignV2(priv, slh, filepath.Base(path), version, sum); err != nil {
				return err
			}
		}
		if err := os.WriteFile(path+".sig", sig, 0644); err != nil {
			return err
		}
		fmt.Println("Signed", path)
	}
	return nil
}

func verify(pubKey, version, path, slhPubKey string) error {
	pub, err := releasesig.ParsePublicKey(pubKey)
	if err != nil {
		return err
	}
	sum, err := hashFile(path)
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(path + ".sig")
	if err != nil {
		return err
	}
	if slhPubKey == "" {
		err = releasesig.Verify(pub, sig, filepath.Base(path), version, sum)
	} else {
		slh, perr := releasesig.ParseSLHPublicKey(slhPubKey)
		if perr != nil {
			return perr
		}
		err = releasesig.VerifyV2(pub, slh, sig, filepath.Base(path), version, sum)
	}
	if err != nil {
		return errors.Join(errors.New("verification failed"), err)
	}
	fmt.Println("Good signature:", filepath.Base(path), version)
	return nil
}
