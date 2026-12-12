// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

func TestCryptoProbeSelectionRequiresOneMatchingSealedLabRecord(t *testing.T) {
	id := strings.Repeat("a", 32)
	name := "/root/artex-image-stage-123.assembled.json"
	record := cryptoBuildRecord{1, "/root/artex-image-stage-123", id, strings.Repeat("b", 64), true, false, false}
	valid, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := selectCryptoBuild(map[string][]byte{name: valid}, id); err != nil || got.Directory != record.Directory {
		t.Fatal("matching sealed laboratory record refused")
	}
	for label, data := range map[string]string{
		"foreign":         strings.Replace(string(valid), id, strings.Repeat("c", 32), 1),
		"production":      strings.Replace(string(valid), `"productionApproved":false`, `"productionApproved":true`, 1),
		"not_lab":         strings.Replace(string(valid), `"labOnly":true`, `"labOnly":false`, 1),
		"schema":          strings.Replace(string(valid), `"schemaVersion":1`, `"schemaVersion":2`, 1),
		"wrong_directory": strings.Replace(string(valid), "stage-123", "stage-124", 1),
		"duplicate_field": strings.Replace(string(valid), `"labOnly":true`, `"labOnly":false,"labOnly":true`, 1),
		"unknown_field":   strings.TrimSuffix(string(valid), "}") + `,"unexpected":true}`,
		"truncated":       string(valid[:len(valid)-1]),
	} {
		t.Run(label, func(t *testing.T) {
			if _, err := selectCryptoBuild(map[string][]byte{name: []byte(data)}, id); err == nil {
				t.Fatal("unsafe record accepted")
			}
		})
	}
	second := strings.Replace(string(valid), "stage-123", "stage-124", 1)
	if _, err := selectCryptoBuild(map[string][]byte{name: valid, "/root/artex-image-stage-124.assembled.json": []byte(second)}, id); err == nil {
		t.Fatal("duplicate matching build accepted")
	}
	many := map[string][]byte{}
	for i := 0; i < 65; i++ {
		many["/root/artex-image-stage-"+strconv.Itoa(i)+".assembled.json"] = valid
	}
	if _, err := selectCryptoBuild(many, id); err == nil {
		t.Fatal("unbounded record inventory accepted")
	}
}

func TestCryptoProbeResponseCannotCarryExtraOrMalformedData(t *testing.T) {
	valid := `{"certificateImported":true,"privateKeyImported":true,"keyMatches":true,"fingerprintMatches":true,"passwordHashed":true,"passwordVerified":true}`
	if got, err := parseCryptoChecks([]byte(valid)); err != nil || !got.PasswordVerified || !got.KeyMatches {
		t.Fatal("fixed typed response refused")
	}
	for _, data := range []string{valid + `{}`, strings.TrimSuffix(valid, "}") + `,"privateKey":"private-value"}`, strings.Replace(valid, `"keyMatches":true`, `"keyMatches":false,"keyMatches":true`, 1), strings.Replace(valid, `"keyMatches":true`, `"KeyMatches":true`, 1), strings.Replace(valid, `"keyMatches":true,`, "", 1), strings.Replace(valid, `"keyMatches":true`, `"keyMatches":"true"`, 1), strings.Repeat(" ", 4097) + valid} {
		if _, err := parseCryptoChecks([]byte(data)); err == nil {
			t.Fatal("unsafe diagnostic response accepted")
		}
	}
}
