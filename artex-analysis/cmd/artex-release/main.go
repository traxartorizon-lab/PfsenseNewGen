// SPDX-License-Identifier: AGPL-3.0-only
// Offline maintainer utility. It never prints or uploads private key material.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

func exclusive(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	defer f.Close()
	if n, err := f.Write(data); err != nil || n != len(data) {
		return errors.New("key_write_failed")
	}
	return f.Sync()
}
func keygen(dir string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return errors.New("absolute_private_directory_required")
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("private_directory_required")
	}
	// Windows callers must first set a private NTFS ACL. os.FileMode alone
	// cannot express or validate a Windows DACL; provision through the PS script.
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return errors.New("private_directory_permissions_required")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		return errors.New("new_empty_private_directory_required")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	publicDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	if err = exclusive(filepath.Join(dir, "release-private.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}), 0600); err != nil {
		return err
	}
	if err = exclusive(filepath.Join(dir, "release-public.pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}), 0600); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"status": "created", "algorithm": "Ed25519", "publicKeyHex": hex.EncodeToString(pub), "privateKeyPrinted": false})
}
func run() error {
	if len(os.Args) < 2 {
		return errors.New("expected_keygen_command")
	}
	switch os.Args[1] {
	case "sign":
		flags := flag.NewFlagSet("sign", flag.ContinueOnError)
		source := flags.String("source-directory", "", "verified release input directory")
		output := flags.String("output-directory", "", "new public artifact directory")
		private := flags.String("private-key", "", "offline private key path; never uploaded")
		version := flags.String("version", "", "integration semantic version")
		sequence := flags.Uint64("sequence", 0, "strictly increasing release sequence")
		commit := flags.String("source-commit", "", "exact published source commit")
		approved := flags.Bool("approve-production", false, "maintainer attestation after complete native validation")
		labMachineUUID := flags.String("lab-machine-uuid", "", "signed laboratory scope for one canonical machine UUID; excludes production approval")
		created := flags.String("created-at", "", "RFC3339 build time; defaults to now")
		if flags.Parse(os.Args[2:]) != nil || flags.NArg() != 0 {
			return errors.New("invalid_arguments")
		}
		when := time.Now().UTC()
		if *created != "" {
			var err error
			when, err = time.Parse(time.RFC3339, *created)
			if err != nil {
				return err
			}
		}
		return signRelease(*source, *output, *private, defaultMetadata(*version, *sequence, *commit, *approved, *labMachineUUID, when))
	case "keygen":
		flags := flag.NewFlagSet("keygen", flag.ContinueOnError)
		dir := flags.String("directory", "", "existing empty private directory")
		if flags.Parse(os.Args[2:]) != nil || flags.NArg() != 0 {
			return errors.New("invalid_arguments")
		}
		return keygen(*dir)
	default:
		return errors.New("unsupported_release_command")
	}
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "release_operation_failed")
		os.Exit(1)
	}
}
