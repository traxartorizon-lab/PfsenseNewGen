// SPDX-License-Identifier: AGPL-3.0-only
// Package noclocal is the local, root-peer transport and durable storage for NOC.
package noclocal

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/noc"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
)

const MaxEnvelope = 18 * 1024
const MaxResponse = 1024 * 1024
const SocketPath = "/usr/local/share/pfsense-ligth-lab/noc.sock"
const StatePath = "/usr/local/share/pfsense-ligth-lab/noc-state.json"
const DefenseStatePath = "/usr/local/share/pfsense-ligth-lab/noc-defense-state.json"

type actor struct {
	Name     string `json:"name"`
	CanRead  bool   `json:"canRead"`
	CanWrite bool   `json:"canWrite"`
}
type envelope struct {
	SchemaVersion int             `json:"schemaVersion"`
	Actor         actor           `json:"actor"`
	Payload       json.RawMessage `json:"payload"`
}
type Response struct {
	OK       bool          `json:"ok"`
	Error    string        `json:"error,omitempty"`
	Snapshot *noc.Snapshot `json:"snapshot,omitempty"`
}

// Only the verified root peer may call this protocol handler. Actor is supplied
// by the native PHP session gateway, never copied from a browser command.
func Handle(data []byte, c *noc.Controller, now time.Time) Response {
	var e envelope
	if c == nil || safejson.Decode(data, &e, MaxEnvelope, false) != nil || e.SchemaVersion != 1 {
		return Response{Error: "invalid_request"}
	}
	command, err := noc.DecodeCommand(e.Payload)
	if err != nil {
		return Response{Error: "invalid_command"}
	}
	identity := noc.Actor{Name: e.Actor.Name, CanRead: e.Actor.CanRead, CanWrite: e.Actor.CanWrite}
	if _, err = c.Execute(noc.Command{Action: "snapshot"}, identity, now); err != nil {
		return Response{Error: errorCode(err)}
	}
	if command.Action != "snapshot" && !identity.CanWrite {
		return Response{Error: "forbidden"}
	}
	// Verify/reconcile the durable intent before reporting a PF confirmation or
	// accepting an operator mutation. A root peer cannot submit observations.
	if err = c.Tick(now); err != nil {
		return Response{Error: errorCode(err)}
	}
	snapshot, err := c.Execute(command, identity, now)
	if err != nil {
		return Response{Error: errorCode(err)}
	}
	return Response{OK: true, Snapshot: &snapshot}
}
func errorCode(err error) string {
	for _, item := range []struct {
		err  error
		code string
	}{{noc.ErrForbidden, "forbidden"}, {noc.ErrStale, "stale_revision"}, {noc.ErrReplay, "replay"}, {noc.ErrNotFound, "not_found"}, {noc.ErrCommand, "invalid_command"}, {noc.ErrCapacity, "capacity"}, {noc.ErrClock, "clock_regression"}, {noc.ErrStore, "persistence_failed"}, {noc.ErrBackend, "backend_failed"}} {
		if errors.Is(err, item.err) {
			return item.code
		}
	}
	return "backend_unavailable"
}
