// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"bytes"
	"encoding/xml"
	"io"
	"regexp"
	"strings"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
)

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

var exchangeInputs = map[string]string{
	"installer-base.iso": "f55dc289eeda16c9698db092c93b3f26a36fdacaadc4fab67876530bd3aeae96",
	"efi.img":            "6cd8ce114bde1f453dbb20a018cd3baad04ef9ee39c923c7918ded858dc654bd",
}

func normalizedUUID(value string) string {
	return strings.ToLower(strings.Trim(value, "{}"))
}

func validateExchangeMetadata(data []byte, exchangeID, partitionUUID string) error {
	var record struct {
		SchemaVersion         int    `json:"schemaVersion"`
		Purpose               string `json:"purpose"`
		ExchangeID            string `json:"exchangeId"`
		RelativeDirectory     string `json:"relativeDirectory"`
		DiskIdentifier        string `json:"diskIdentifier"`
		GPTDiskGUID           string `json:"gptDiskGuid"`
		PartitionGUID         string `json:"partitionGuid"`
		PartitionNumber       int    `json:"partitionNumber"`
		VolumeLabel           string `json:"volumeLabel"`
		SizeBytes             int64  `json:"sizeBytes"`
		VMID                  string `json:"vmId"`
		ControllerNumber      int    `json:"controllerNumber"`
		ControllerLocation    int    `json:"controllerLocation"`
		ExistingDisksModified bool   `json:"existingDisksModified"`
		ProductionApproved    bool   `json:"productionApproved"`
		SourceFiles           []struct {
			Name   string `json:"name"`
			SHA256 string `json:"sha256"`
		} `json:"sourceFiles"`
	}
	if safejson.Decode(data, &record, 16384, false) != nil || record.SchemaVersion != 1 || record.Purpose != "factory_artifact_exchange" || record.ExchangeID != exchangeID || record.RelativeDirectory != `artifacts\offline\exchange-`+exchangeID || !uuidPattern.MatchString(normalizedUUID(record.DiskIdentifier)) || !uuidPattern.MatchString(normalizedUUID(record.GPTDiskGUID)) || normalizedUUID(record.PartitionGUID) != partitionUUID || record.PartitionNumber != 2 || record.VolumeLabel != "ARTEXBUILD" || record.SizeBytes != 8<<30 || record.VMID != "4a72e797-ec6a-4408-88e3-6937bb6fca3a" || record.ControllerNumber != 0 || record.ControllerLocation != 2 || record.ExistingDisksModified || record.ProductionApproved || len(record.SourceFiles) != 2 {
		return ErrSource
	}
	seen := map[string]bool{}
	for _, file := range record.SourceFiles {
		if seen[file.Name] || exchangeInputs[file.Name] != file.SHA256 || file.SHA256 == "" {
			return ErrSource
		}
		seen[file.Name] = true
	}
	return nil
}

type geomProvider struct {
	ID        string `xml:"id,attr"`
	Name      string `xml:"name"`
	MediaSize int64  `xml:"mediasize"`
	Config    struct {
		RawUUID string `xml:"rawuuid"`
		Type    string `xml:"type"`
	} `xml:"config"`
}

type geomEntry struct {
	Name      string         `xml:"name"`
	Providers []geomProvider `xml:"provider"`
	Consumers []struct {
		Provider struct {
			Ref string `xml:"ref,attr"`
		} `xml:"provider"`
	} `xml:"consumer"`
	Config struct {
		Scheme string `xml:"scheme"`
	} `xml:"config"`
}

// ExchangePartition binds a GPT partition UUID to its actual 8-GiB DISK
// provider. Names or filesystem labels alone never authorize a writable mount.
func ExchangePartition(data []byte, partitionUUID string) (string, error) {
	if !uuidPattern.MatchString(partitionUUID) || len(data) == 0 || len(data) > 2<<20 {
		return "", ErrSource
	}
	// encoding/xml does not resolve external entities. Explicitly reject DTDs.
	scan := xml.NewDecoder(bytes.NewReader(data))
	for {
		token, err := scan.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", ErrSource
		}
		if _, directive := token.(xml.Directive); directive {
			return "", ErrSource
		}
	}
	var mesh struct {
		XMLName xml.Name `xml:"mesh"`
		Classes []struct {
			Name  string      `xml:"name"`
			Geoms []geomEntry `xml:"geom"`
		} `xml:"class"`
	}
	if xml.Unmarshal(data, &mesh) != nil || len(mesh.Classes) > 128 {
		return "", ErrSource
	}
	type providerRecord struct {
		class, geom string
		provider    geomProvider
	}
	providers := map[string]providerRecord{}
	for _, class := range mesh.Classes {
		for _, geom := range class.Geoms {
			for _, provider := range geom.Providers {
				if provider.ID == "" || len(provider.ID) > 128 || len(providers) >= 4096 {
					return "", ErrSource
				}
				if _, duplicate := providers[provider.ID]; duplicate {
					return "", ErrSource
				}
				providers[provider.ID] = providerRecord{class.Name, geom.Name, provider}
			}
		}
	}
	selected := ""
	for _, class := range mesh.Classes {
		if class.Name != "PART" {
			continue
		}
		for _, geom := range class.Geoms {
			for _, provider := range geom.Providers {
				if provider.Config.RawUUID != partitionUUID {
					continue
				}
				if selected != "" || geom.Config.Scheme != "GPT" || provider.Config.Type != "ms-basic-data" || len(geom.Consumers) != 1 || !regexp.MustCompile(`^da[0-9]{1,3}$`).MatchString(geom.Name) || provider.Name != geom.Name+"p2" || provider.MediaSize <= 7<<30 || provider.MediaSize >= 8<<30 {
					return "", ErrSource
				}
				disk, ok := providers[geom.Consumers[0].Provider.Ref]
				if !ok || disk.class != "DISK" || disk.geom != geom.Name || disk.provider.Name != geom.Name || disk.provider.MediaSize != 8<<30 {
					return "", ErrSource
				}
				selected = "/dev/" + provider.Name
			}
		}
	}
	if selected == "" {
		return "", ErrSource
	}
	return selected, nil
}
