//go:build !freebsd

// SPDX-License-Identifier: AGPL-3.0-only
package labnet

import (
	"context"
	"errors"
)

// Network is unavailable outside FreeBSD; it never emulates packet proof.
type Network struct{}

func New(context.Context) *Network            { return &Network{} }
func (*Network) Setup() error                 { return errors.New("lab_network_requires_freebsd") }
func (*Network) Interface() string            { return "" }
func (*Network) UserOpen() *uint32            { return nil }
func (*Network) Probe(byte, bool, bool) error { return errors.New("lab_network_requires_freebsd") }
func (*Network) Cleanup() error               { return errors.New("lab_network_requires_freebsd") }
