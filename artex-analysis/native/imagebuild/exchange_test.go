// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"strings"
	"testing"
)

func TestExchangePartitionRequiresUUIDAndDiskBinding(t *testing.T) {
	uuid := "e1871b87-b030-456d-aa35-c322bd014929"
	fixture := `<mesh><class><name>DISK</name><geom><name>da1</name><provider id="disk"><name>da1</name><mediasize>8589934592</mediasize></provider></geom></class><class><name>PART</name><geom><name>da1</name><config><scheme>GPT</scheme></config><consumer><provider ref="disk"/></consumer><provider id="part"><name>da1p2</name><mediasize>8572108800</mediasize><config><rawuuid>` + uuid + `</rawuuid><type>ms-basic-data</type></config></provider></geom></class></mesh>`
	if name, err := ExchangePartition([]byte(fixture), uuid); err != nil || name != "/dev/da1p2" {
		t.Fatal("valid exchange binding rejected")
	}
	for name, altered := range map[string]string{
		"wrong size":         strings.ReplaceAll(fixture, "8589934592", "34359738368"),
		"wrong reference":    strings.ReplaceAll(fixture, `ref="disk"`, `ref="part"`),
		"wrong type":         strings.ReplaceAll(fixture, "ms-basic-data", "freebsd-ufs"),
		"wrong scheme":       strings.ReplaceAll(fixture, ">GPT<", ">MBR<"),
		"wrong UUID":         strings.ReplaceAll(fixture, uuid, "11111111-1111-1111-1111-111111111111"),
		"unsafe path":        strings.ReplaceAll(fixture, "da1p2", "../../da0"),
		"duplicate provider": strings.ReplaceAll(fixture, `id="part"`, `id="disk"`),
		"DTD":                `<!DOCTYPE mesh>` + fixture,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ExchangePartition([]byte(altered), uuid); err == nil {
				t.Fatal("unsafe exchange accepted")
			}
		})
	}
}

func TestExchangeMetadataRequiresExactRecordedInputs(t *testing.T) {
	id := "18eab48d367345b18d67a61cf808d01b"
	uuid := "e1871b87-b030-456d-aa35-c322bd014929"
	fixture := `{"schemaVersion":1,"purpose":"factory_artifact_exchange","exchangeId":"` + id + `","relativeDirectory":"artifacts\\offline\\exchange-` + id + `","diskIdentifier":"1312CEF3-E389-4877-B366-B716C9ADA663","gptDiskGuid":"{e93206f5-2fa2-41d5-b050-2bd16f7becd2}","partitionGuid":"{` + uuid + `}","partitionNumber":2,"volumeLabel":"ARTEXBUILD","sizeBytes":8589934592,"vmId":"4a72e797-ec6a-4408-88e3-6937bb6fca3a","controllerNumber":0,"controllerLocation":2,"existingDisksModified":false,"productionApproved":false,"sourceFiles":[{"name":"installer-base.iso","sha256":"f55dc289eeda16c9698db092c93b3f26a36fdacaadc4fab67876530bd3aeae96"},{"name":"efi.img","sha256":"6cd8ce114bde1f453dbb20a018cd3baad04ef9ee39c923c7918ded858dc654bd"}]}`
	if validateExchangeMetadata([]byte(fixture), id, uuid) != nil {
		t.Fatal("valid exchange metadata rejected")
	}
	for name, altered := range map[string]string{
		"wrong exchange":         strings.ReplaceAll(fixture, id, strings.Repeat("0", 32)),
		"wrong partition":        strings.ReplaceAll(fixture, uuid, "11111111-1111-1111-1111-111111111111"),
		"old slot":               strings.ReplaceAll(fixture, `"controllerLocation":2`, `"controllerLocation":1`),
		"existing disk modified": strings.ReplaceAll(fixture, `"existingDisksModified":false`, `"existingDisksModified":true`),
		"wrong hash":             strings.ReplaceAll(fixture, exchangeInputs["efi.img"], strings.Repeat("0", 64)),
		"duplicate input":        strings.ReplaceAll(fixture, `"efi.img"`, `"installer-base.iso"`),
		"duplicate key":          strings.ReplaceAll(fixture, `"schemaVersion":1`, `"schemaVersion":1,"schemaVersion":1`),
		"unknown field":          strings.ReplaceAll(fixture, `"schemaVersion":1`, `"extra":true,"schemaVersion":1`),
	} {
		t.Run(name, func(t *testing.T) {
			if validateExchangeMetadata([]byte(altered), id, uuid) == nil {
				t.Fatal("unsafe exchange metadata accepted")
			}
		})
	}
}
