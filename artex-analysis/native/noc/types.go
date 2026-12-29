// SPDX-License-Identifier: AGPL-3.0-only
// Package noc coordinates trusted collector observations and authenticated local
// operator commands. It owns no listeners and performs no authentication: only a
// privileged local gateway may construct Actor values or call Observe.
package noc

import (
	"errors"
	analysis "github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis"
	"sync"
	"sync/atomic"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/behavior"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/sensor"
)

const (
	MaxBlocks       = 128
	MaxExceptions   = 128
	MaxAudit        = 256
	MaxReplay       = 128
	MaxRequestBytes = 16 * 1024
	MaxRevision     = policy.MaxSafeInteger
)

var (
	ErrCommand          = errors.New("invalid_command")
	ErrForbidden        = errors.New("forbidden")
	ErrStale            = errors.New("stale_revision")
	ErrReplay           = errors.New("replay")
	ErrNotFound         = errors.New("not_found")
	ErrObservation      = errors.New("invalid_observation")
	ErrStaleObservation = errors.New("stale_observation")
	ErrCapacity         = errors.New("capacity")
	ErrClock            = errors.New("clock_regression")
	ErrStore            = errors.New("persistence_failed")
	ErrBackend          = errors.New("backend_failed")
	ErrState            = errors.New("invalid_state")
)

// Set must return success only after verifying actual backend state. The
// implementation must constrain its own interface, alias and address scope.
// Calls are serialized. An error may represent an uncertain partial effect;
// the durable pending transaction is retained and must be reconciled.
type Backend interface{ Set(Block, bool) error }

// BatchVerifier checks the complete desired set once per Tick, avoiding one
// subprocess per unchanged block on small appliances.
type BatchVerifier interface {
	Verify([]Block, time.Time) error
}

// Save must durably replace the complete state, or return an error. It must
// neither retain nor modify the supplied value. Loading belongs to the gateway.
type Store interface{ Save(State) error }

type Actor struct {
	Name              string
	CanRead, CanWrite bool
}

type Command struct {
	Action           string `json:"action"`
	BlockID          string `json:"blockId,omitempty"`
	ExpectedRevision uint64 `json:"expectedRevision,omitempty"`
	Minutes          int    `json:"minutes,omitempty"`
	Reason           string `json:"reason,omitempty"`
	ExceptionID      string `json:"exceptionId,omitempty"`
	RequestID        string `json:"requestId,omitempty"`
}

// Observation is an internal policy result, never decoded from an operator
// command. The collector must authenticate evidence and asset bindings first.
type Observation struct {
	Block              policy.Block
	Interface, Risk    string
	OriginInterface    string
	ObservedAt         time.Time
	AssetID, BindingID string
	Generation         uint64
}

// Block is the durable record passed to the constrained backend. Policy retains
// evidence and state-invalidation details; Revision is the operator revision.
type Block struct {
	BindingInvalidated bool         `json:"bindingInvalidated,omitempty"`
	ID                 string       `json:"id"`
	Revision           uint64       `json:"revision"`
	Action             string       `json:"action"`
	Alias              string       `json:"alias"`
	IP                 string       `json:"ip"`
	Interface          string       `json:"interface"`
	OriginInterface    string       `json:"originInterface,omitempty"`
	Risk               string       `json:"risk"`
	ObservedAt         time.Time    `json:"observedAt"`
	ExpiresAt          time.Time    `json:"expiresAt"`
	Status             string       `json:"status"`
	Reason             string       `json:"reason"`
	Policy             policy.Block `json:"policy"`
	SourceRevision     uint64       `json:"sourceRevision"`
	Desired            bool         `json:"desired"`
	LastApplied        bool         `json:"lastApplied"`
	Confirmed          bool         `json:"confirmed"`
	ReleasedUntil      time.Time    `json:"releasedUntil"`
	AssetID            string       `json:"assetId"`
	BindingID          string       `json:"bindingId"`
	Generation         uint64       `json:"generation"`
}

type Exception struct {
	ID         string    `json:"id"`
	BlockID    string    `json:"blockId"`
	Action     string    `json:"action"`
	IP         string    `json:"ip"`
	Interface  string    `json:"interface"`
	Reason     string    `json:"reason"`
	Operator   string    `json:"operator"`
	CreatedAt  time.Time `json:"createdAt"`
	AssetID    string    `json:"assetId,omitempty"`
	BindingID  string    `json:"bindingId,omitempty"`
	Generation uint64    `json:"generation,omitempty"`
}

type Audit struct {
	ID       string    `json:"id"`
	At       time.Time `json:"at"`
	Operator string    `json:"operator"`
	Action   string    `json:"action"`
	BlockID  string    `json:"blockId"`
	Reason   string    `json:"reason"`
	Result   string    `json:"result"`
}

type Replay struct {
	RequestID string    `json:"requestId"`
	At        time.Time `json:"at"`
}
type Transaction struct {
	BlockID     string `json:"blockId"`
	Desired     bool   `json:"desired"`
	FinalStatus string `json:"finalStatus"`
	AuditID     string `json:"auditId"`
}

// Pending is a write-ahead journal. On restart New marks every block as pending
// until Tick reasserts and verifies the time-current desired state. There is no
// claim of atomicity between disk and the firewall.
type State struct {
	Version    int           `json:"version"`
	Mode       string        `json:"mode"`
	Sequence   uint64        `json:"sequence"`
	LastNow    time.Time     `json:"lastNow"`
	Blocks     []Block       `json:"blocks"`
	Exceptions []Exception   `json:"exceptions"`
	Audit      []Audit       `json:"audit"`
	Replay     []Replay      `json:"replay"`
	Pending    []Transaction `json:"pending"`
}

type SnapshotBlock struct {
	ID              string    `json:"id"`
	Revision        uint64    `json:"revision"`
	Action          string    `json:"action"`
	Alias           string    `json:"alias"`
	IP              string    `json:"ip"`
	Interface       string    `json:"interface"`
	OriginInterface string    `json:"originInterface,omitempty"`
	Risk            string    `json:"risk"`
	ObservedAt      time.Time `json:"observedAt"`
	ExpiresAt       time.Time `json:"expiresAt"`
	Status          string    `json:"status"`
	Reason          string    `json:"reason"`
	EvidenceID      string    `json:"evidenceId"`
	AssetID         string    `json:"assetId"`
	BindingID       string    `json:"bindingId"`
	Generation      uint64    `json:"generation"`
	DecisionSource  string    `json:"decisionSource"`
}

type Snapshot struct {
	LAN         *behavior.LANReport     `json:"lanWatch,omitempty"`
	Sensor      *SensorSnapshot         `json:"sensor,omitempty"`
	Mode        string                  `json:"mode"`
	Sequence    uint64                  `json:"sequence"`
	GeneratedAt time.Time               `json:"generatedAt"`
	Healthy     bool                    `json:"healthy"`
	Blocks      []SnapshotBlock         `json:"blocks"`
	Exceptions  []Exception             `json:"exceptions"`
	Audit       []Audit                 `json:"audit"`
	Notices     []string                `json:"notices"`
	Usage       *analysis.UsageSnapshot `json:"usage,omitempty"`
}
type SensorSnapshot struct {
	State        string            `json:"state"`
	Epoch        uint64            `json:"epoch"`
	LastMetadata *time.Time        `json:"lastMetadata,omitempty"`
	Flows        []sensor.FlowView `json:"flows"`
}

type Controller struct {
	mu                  sync.Mutex
	state               State
	backend             Backend
	store               Store
	healthy             bool
	clock               time.Time
	mode                string
	collectorReady      atomic.Bool
	collectorOverloaded atomic.Bool
	analysisState       atomic.Value
	usage               atomic.Value
	sensorState         atomic.Value
	lanReport           atomic.Pointer[behavior.LANReport]
}

func (c *Controller) SetLANReport(r behavior.LANReport) { c.lanReport.Store(&r) }
