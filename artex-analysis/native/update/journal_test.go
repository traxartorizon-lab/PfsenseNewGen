// SPDX-License-Identifier: AGPL-3.0-only
package update

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
)

// Exercise the actual decoder used by nativeStorage.Load, rather than the
// in-memory transaction disk's json.Unmarshal shortcut.
func TestNativeJournalEncodingBoundary(t *testing.T) {
	for _, legacy := range []bool{true, false} {
		image := legacyLabImage(3)
		if !legacy {
			b := labBundle(4)
			image = &InstalledImage{Metadata: b.release.Metadata(), Contents: b.files}
		}
		image.Metadata.Targets = []Target{{Edition: "CE", Version: "2.9.2", Arch: "amd64", KernelABI: 1600018, PHPMajorMinor: "8.5"}}
		state := Installation{SchemaVersion: 1, Floor: image.Metadata.Sequence, Active: image}
		data, err := json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		var got Installation
		if safejson.DecodePrivateState(data, &got, maxInstallationJSONBytes) != nil || !validInstallation(got) {
			t.Fatalf("native journal rejects standard JSON encoding: legacy=%v bytes=%d", legacy, len(data))
		}
	}
}

func TestNativeJournalLargeBinaryAndNullableImages(t *testing.T) {
	// Real release images contain multi-megabyte binaries encoded as base64.
	state := Installation{SchemaVersion: 1, Floor: 3, Active: legacyLabImage(3)}
	state.Active.Metadata.Targets = []Target{{Edition: "CE", Version: "2.9.2", Arch: "amd64", KernelABI: 1600018, PHPMajorMinor: "8.5"}}
	state.Active.Contents["artexd"] = bytes.Repeat([]byte{1, 2, 3}, 700000)
	for i := range state.Active.Metadata.Files {
		if state.Active.Metadata.Files[i].Name == "artexd" {
			data := state.Active.Contents["artexd"]
			sum := sha256.Sum256(data)
			state.Active.Metadata.Files[i].Bytes = int64(len(data))
			state.Active.Metadata.Files[i].SHA256 = hex.EncodeToString(sum[:])
		}
	}
	data, _ := json.Marshal(state)
	var got Installation
	if len(data) <= 1048576 || safejson.DecodePrivateState(data, &got, maxInstallationJSONBytes) != nil || !validInstallation(got) || !bytes.Equal(got.Active.Contents["artexd"], state.Active.Contents["artexd"]) || got.Pending != nil || got.Previous != nil {
		t.Fatal("bounded private binary journal was not round-tripped")
	}
	for _, bad := range []string{`{"floor":1,"floor":2}`, `{"Floor":1}`, `{"unknown":1}`, `{"schemaVersion":null}`, `{"active":{"contents":{"artexd":"%%%"}}}`} {
		if safejson.DecodePrivateState([]byte(bad), &got, maxInstallationJSONBytes) == nil {
			t.Fatal("ambiguous journal accepted", bad)
		}
	}
	if safejson.DecodePrivateState(data, &got, len(data)-1) == nil {
		t.Fatal("private journal size limit bypassed")
	}
	state.Active.Metadata.Files[0].Name = "external/file"
	data, _ = json.Marshal(state)
	if safejson.DecodePrivateState(data, &got, maxInstallationJSONBytes) != nil || validInstallation(got) {
		t.Fatal("namespace validation was bypassed")
	}
}
