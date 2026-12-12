//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/imageidentity"
)

// ProbeCryptoBuild compares only process environments using an assembled,
// digest-bound lab tree. Synthetic secrets exist only in memory and stdin.
func ProbeCryptoBuild(buildID string) error {
	if os.Getuid() != 0 || os.Geteuid() != 0 || !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(buildID) {
		return ErrSource
	}
	names, err := filepath.Glob("/root/artex-image-stage-*.assembled.json")
	if err != nil || len(names) > 64 {
		return ErrSource
	}
	records := map[string][]byte{}
	for _, name := range names {
		data, err := readProtected(name, 32768)
		if err != nil {
			return ErrSource
		}
		records[name] = data
	}
	record, err := selectCryptoBuild(records, buildID)
	if err != nil || !trustedParents(record.Directory, map[string]bool{}) {
		return ErrSource
	}
	info, err := os.Lstat(record.Directory)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return ErrSource
	}
	before, err := TreeDigest(record.Directory)
	if err != nil || before != record.TreeSHA256 {
		return fmt.Errorf("%w: crypto_probe_tree_digest", ErrSource)
	}
	password, err := imageidentity.Password()
	if err != nil {
		return ErrSource
	}
	identity, err := imageidentity.Generate(password, time.Now().UTC())
	if err != nil {
		return ErrSource
	}
	request := struct {
		Certificate string `json:"certificate"`
		PrivateKey  string `json:"privateKey"`
		Fingerprint string `json:"certificateSha256"`
		Password    string `json:"password"`
	}{identity.CertificatePEM, identity.PrivateKeyPEM, identity.CertificateSHA256, password}
	input, err := json.Marshal(request)
	if err != nil || len(input) > 16384 {
		return ErrSource
	}
	type outcome struct {
		Case           string       `json:"case"`
		ProcessSuccess bool         `json:"processSuccess"`
		Checks         cryptoChecks `json:"checks"`
	}
	var results []outcome
	cleanup, mountErr := minimalDevices(record.Directory)
	if mountErr == nil {
		defer cleanup()
		for _, test := range []struct {
			name string
			env  []string
		}{
			{"runtime", nil},
			{"runtime_home", []string{"HOME=/root"}},
			{"builder", []string{"HOME=/root", "OPENSSL_CONF=/dev/null"}},
		} {
			arguments := []string{"-i", "PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin", "LC_ALL=C"}
			arguments = append(arguments, test.env...)
			arguments = append(arguments, "/usr/local/bin/php", "-d", "display_errors=0", "-d", "display_startup_errors=0", "-d", "log_errors=0", "-d", "error_reporting=0", "-d", "auto_prepend_file=", "-d", "auto_append_file=", "-r", cryptoProbePHP)
			output, err := chrootStage(record.Directory, "/usr/bin/env", input, arguments...)
			result := outcome{Case: test.name}
			if err == nil {
				if checks, err := parseCryptoChecks(output); err == nil {
					result.ProcessSuccess, result.Checks = true, checks
				}
			}
			results = append(results, result)
		}
		mountErr = cleanup()
	}
	// Check after unmount even on an operational failure. No report may claim
	// preservation if cleanup or the content/metadata comparison is uncertain.
	after, digestErr := TreeDigest(record.Directory)
	if mountErr != nil || digestErr != nil || after != before {
		return fmt.Errorf("%w: crypto_probe_tree_preservation_unproven", ErrSource)
	}
	if len(results) != 3 {
		return fmt.Errorf("%w: crypto_probe_not_completed", ErrSource)
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		TreePreserved bool      `json:"treePreserved"`
		Cases         []outcome `json:"cases"`
	}{true, results})
}
