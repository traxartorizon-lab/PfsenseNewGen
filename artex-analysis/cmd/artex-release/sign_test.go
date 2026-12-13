// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/update"
)

func TestLabSignerPreservesScopeWithoutProductionAttestation(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	uuid := "12345678-1234-1234-1234-123456789abc"
	files := map[string][]byte{}
	for name := range update.ReleaseFiles() {
		files[name] = []byte(name)
	}
	m := defaultMetadata("0.1.0", 1, strings.Repeat("a", 64), false, uuid, now)
	manifest, _, err := update.AssembleRelease(m, files)
	if err != nil {
		t.Fatal(err)
	}
	var got update.Manifest
	if json.Unmarshal(manifest, &got) != nil || got.ProductionReady || got.LabMachineUUID != uuid {
		t.Fatal("signed_lab_scope_lost_or_production_attested")
	}
	m.ProductionReady = true
	if _, _, err = update.AssembleRelease(m, files); err == nil {
		t.Fatal("production_and_lab_scope_assembled")
	}
	m.LabMachineUUID = ""
	manifest, _, err = update.AssembleRelease(m, files)
	if err != nil || bytes.Contains(manifest, []byte("labMachineUuid")) {
		t.Fatal("production_manifest_format_changed")
	}
}
