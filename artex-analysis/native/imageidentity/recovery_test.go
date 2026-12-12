// SPDX-License-Identifier: AGPL-3.0-only
package imageidentity

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestInitializationCrashCheckpoints(t *testing.T) {
	id := strings.Repeat("a", 32)
	fingerprint := strings.Repeat("b", 64)
	pending := []byte(`<pfsense><installedpackages><arteximage><buildid>` + id + `</buildid></arteximage></installedpackages></pfsense>`)
	applied := []byte(`<pfsense><installedpackages></installedpackages></pfsense>`)
	journal, err := json.Marshal(initializationJournal{BuildID: id, Profile: "light", WAN: "em0", LAN: "em1", Fingerprint: fingerprint, LabOnly: true})
	if err != nil {
		t.Fatal("journal encoding failed")
	}
	ready := []byte(`{"buildId":"` + id + `","identityReady":true,"passwordVerified":true,"certificateSha256":"` + fingerprint + `","labOnly":true}`)
	for _, checkpoint := range []struct {
		name   string
		xml    []byte
		proof  []byte
		exists bool
		state  initializationState
	}{
		{"before journal", pending, nil, false, initializationNew},
		{"journal committed before adapter", pending, journal, true, initializationNew},
		{"adapter committed before ready proof", applied, journal, true, initializationRecover},
		{"ready proof committed before reboot", applied, ready, true, initializationReady},
		{"factory reset with previous ready proof", pending, ready, true, initializationNew},
	} {
		t.Run(checkpoint.name, func(t *testing.T) {
			state, recovery, err := planInitialization(checkpoint.xml, checkpoint.proof, checkpoint.exists, id, "light")
			if err != nil || state != checkpoint.state {
				t.Fatal("incorrect initialization disposition")
			}
			if state == initializationRecover && (recovery.Fingerprint != fingerprint || recovery.WAN != "em0" || recovery.LAN != "em1") {
				t.Fatal("recovery expectations changed")
			}
		})
	}
}

func TestInitializationRejectsUntrustedOrIncompleteJournal(t *testing.T) {
	id := strings.Repeat("a", 32)
	journal := `{"buildId":"` + id + `","profile":"light","wan":"em0","lan":"em1","identityReady":false,"passwordVerified":false,"certificateSha256":"` + strings.Repeat("b", 64) + `","labOnly":true}`
	pending := `<pfsense><installedpackages><arteximage><buildid>` + id + `</buildid></arteximage></installedpackages></pfsense>`
	applied := `<pfsense/>`
	for _, test := range []struct {
		name  string
		proof string
	}{
		{"empty", ""},
		{"previous invalidation format", `{"identityReady":false}`},
		{"missing false flag", strings.Replace(journal, `"passwordVerified":false,`, "", 1)},
		{"mixed flags", strings.Replace(journal, `"identityReady":false`, `"identityReady":true`, 1)},
		{"foreign build", strings.Replace(journal, id, strings.Repeat("c", 32), 1)},
		{"foreign profile", strings.Replace(journal, `"profile":"light"`, `"profile":"high"`, 1)},
		{"missing fingerprint", strings.Replace(journal, strings.Repeat("b", 64), "", 1)},
		{"duplicate field", strings.Replace(journal, `"identityReady":false`, `"identityReady":true,"identityReady":false`, 1)},
		{"alias field", strings.Replace(journal, `"identityReady":false`, `"IdentityReady":false`, 1)},
		{"same interface", strings.Replace(journal, `"lan":"em1"`, `"lan":"em0"`, 1)},
		{"invalid interface", strings.Replace(journal, `"lan":"em1"`, `"lan":"../em1"`, 1)},
		{"not lab", strings.Replace(journal, `"labOnly":true`, `"labOnly":false`, 1)},
		{"trailing object", journal + `{}`},
		{"excess size", strings.Repeat(" ", 4097) + journal},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, xml := range []string{pending, applied} {
				if _, _, err := planInitialization([]byte(xml), []byte(test.proof), true, id, "light"); err == nil {
					t.Fatal("invalid private record authorized initialization")
				}
			}
		})
	}
	if _, _, err := planInitialization([]byte(applied), nil, false, id, "light"); err == nil {
		t.Fatal("marker removal without a journal authorized recovery")
	}
	duplicate := strings.Replace(pending, `</installedpackages>`, `<arteximage><buildid>`+id+`</buildid></arteximage></installedpackages>`, 1)
	if _, _, err := planInitialization([]byte(duplicate), []byte(journal), true, id, "light"); err == nil {
		t.Fatal("duplicate marker authorized initialization")
	}
}

func TestRecoveryUsesOnlyExistingValidatedCredential(t *testing.T) {
	password, err := Password()
	if err != nil {
		t.Fatal("credential generation failed")
	}
	data, err := json.Marshal(struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}{"admin", password})
	if err != nil {
		t.Fatal("credential encoding failed")
	}
	actual, err := recoveryPassword(data)
	if err != nil || actual != password {
		t.Fatal("existing credential was not preserved")
	}
	for _, invalid := range [][]byte{
		nil, []byte(`{}`), []byte(`{"username":"admin","password":"invalid"}`),
		[]byte(strings.Replace(string(data), `"username":"admin"`, `"username":"other"`, 1)),
		[]byte(strings.Replace(string(data), `"username":"admin"`, `"username":"other","username":"admin"`, 1)),
		append(append([]byte{}, data...), []byte(`{}`)...),
	} {
		if _, err := recoveryPassword(invalid); err == nil {
			t.Fatal("invalid credential accepted for recovery")
		}
	}
}
