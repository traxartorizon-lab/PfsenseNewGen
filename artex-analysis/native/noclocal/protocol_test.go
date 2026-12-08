// SPDX-License-Identifier: AGPL-3.0-only
package noclocal

import (
	"encoding/json"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/noc"
	"testing"
	"time"
)

type noBackend struct{}

func (noBackend) Set(noc.Block, bool) error { return nil }

type memoryStore struct{}

func (memoryStore) Save(noc.State) error { return nil }
func TestRootGatewayEnvelopeIsStrictAndRolesRemainEnforced(t *testing.T) {
	c, err := noc.New(noc.State{Version: 1}, noBackend{}, memoryStore{})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)
	valid := `{"schemaVersion":1,"actor":{"name":"viewer","canRead":true,"canWrite":false},"payload":{"action":"snapshot"}}`
	if r := Handle([]byte(valid), c, now); !r.OK || r.Snapshot == nil {
		t.Fatal(r)
	}
	for _, data := range []string{
		`{"schemaVersion":1,"actor":{"name":"viewer","canRead":false,"canWrite":false},"payload":{"action":"snapshot"}}`,
		`{"schemaVersion":1,"actor":{"name":"viewer","canRead":true,"canWrite":false},"payload":{"action":"release_temporary","blockId":"x","expectedRevision":1,"minutes":15,"reason":"verified","requestId":"request-001"}}`,
		`{"schemaVersion":1,"actor":{"name":"viewer","canRead":true,"canWrite":false},"payload":{"action":"snapshot","action":"snapshot"}}`,
		`{"schemaVersion":1,"actor":{"name":"viewer","canRead":true,"canWrite":false},"payload":{"action":"snapshot","actor":{"canWrite":true}}}`,
		`{"schemaVersion":1,"schemaVersion":1,"actor":{"name":"viewer","canRead":true,"canWrite":false},"payload":{"action":"snapshot"}}`,
	} {
		if r := Handle([]byte(data), c, now); r.OK {
			t.Fatal("unsafe envelope accepted")
		}
	}
}
func TestProtocolDoesNotLeakBackendErrorDetails(t *testing.T) {
	if r := Handle([]byte(`{}`), nil, time.Now()); r.Error != "invalid_request" {
		t.Fatal(r)
	}
	if b, err := json.Marshal(Response{Error: "forbidden"}); err != nil || string(b) != `{"ok":false,"error":"forbidden"}` {
		t.Fatal(string(b), err)
	}
}
