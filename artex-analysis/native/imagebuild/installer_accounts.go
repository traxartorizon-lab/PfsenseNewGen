// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"bytes"
	"encoding/json"
	"io"
)

const InstallerSHA256 = "f55dc289eeda16c9698db092c93b3f26a36fdacaadc4fab67876530bd3aeae96"

type InstallerAccounts struct {
	SchemaVersion int    `json:"schemaVersion"`
	SourceSHA256  string `json:"sourceSha256"`
	Master        string `json:"master"`
	Group         string `json:"group"`
}

// This host-side transform consumes only the checksum-verified original ISO's
// public account templates. Its output contains locked system accounts only.
func SanitizeInstallerAccounts(input io.Reader, output io.Writer) error {
	data, err := io.ReadAll(io.LimitReader(input, 512<<10+1))
	if err != nil || len(data) > 512<<10 {
		return ErrSource
	}
	var accounts InstallerAccounts
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&accounts) != nil || accounts.SchemaVersion != 1 || accounts.SourceSHA256 != InstallerSHA256 {
		return ErrSource
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return ErrSource
	}
	accounts.Master, accounts.Group, err = SystemAccounts(accounts.Master, accounts.Group)
	clear(data)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(accounts)
}
