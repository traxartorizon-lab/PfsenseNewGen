//go:build !freebsd || !amd64

// SPDX-License-Identifier: AGPL-3.0-only
package noclocal

import (
	"context"
	"errors"
	analysis "github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/noc"
)

var unsupported = errors.New("noc_local_requires_freebsd_amd64")

type Store struct{}

func (*Store) LoadUsage() (analysis.UsageState, error) { return analysis.UsageState{}, unsupported }
func (*Store) SaveUsage(analysis.UsageState) error     { return unsupported }

func OpenStore() (*Store, error)                   { return nil, unsupported }
func OpenDefenseStore() (*Store, error)            { return nil, unsupported }
func ReadDefenseState() (noc.State, error)         { return noc.State{}, unsupported }
func (*Store) Load() (noc.State, error)            { return noc.State{}, unsupported }
func (*Store) Save(noc.State) error                { return unsupported }
func (*Store) Close() error                        { return nil }
func (*Store) PrepareSocket() error                { return unsupported }
func Serve(context.Context, *noc.Controller) error { return unsupported }
