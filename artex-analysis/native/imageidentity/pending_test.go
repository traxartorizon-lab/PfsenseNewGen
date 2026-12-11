// SPDX-License-Identifier: AGPL-3.0-only
package imageidentity

import (
	"strings"
	"testing"
)

func TestPendingConfigurationRequiresExactFactoryMarker(t *testing.T) {
	id := strings.Repeat("a", 32)
	marker := "<arteximage><buildid>" + id + "</buildid></arteximage>"
	for _, test := range []struct {
		name, xml string
		pending   bool
		refuse    bool
	}{
		{"pending", "<pfsense><installedpackages>" + marker + "</installedpackages></pfsense>", true, false},
		{"initialized", "<pfsense><installedpackages/></pfsense>", false, false},
		{"comment", "<pfsense><!--" + marker + "--></pfsense>", false, false},
		{"unrelated", "<pfsense><system>" + marker + "</system></pfsense>", false, false},
		{"duplicate", "<pfsense><installedpackages>" + marker + marker + "</installedpackages></pfsense>", false, true},
		{"wrong build", "<pfsense><installedpackages>" + strings.ReplaceAll(marker, id, strings.Repeat("b", 32)) + "</installedpackages></pfsense>", false, true},
		{"trailing root", "<pfsense/><pfsense/>", false, true},
		{"trailing text", "<pfsense/>unexpected", false, true},
		{"truncated", "<pfsense>", false, true},
		{"doctype", "<!DOCTYPE pfsense><pfsense/>", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			pending, err := PendingConfiguration([]byte(test.xml), id)
			if pending != test.pending || (err != nil) != test.refuse {
				t.Fatal("unsafe factory marker decision")
			}
		})
	}
}
