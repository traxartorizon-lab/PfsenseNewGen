//go:build !freebsd

// SPDX-License-Identifier: AGPL-3.0-only
package labnet

import (
	"context"
	"errors"
)

type Extended struct{}

func NewExtended(context.Context) *Extended { return &Extended{} }
func (*Extended) LAN() string               { return "" }
func (*Extended) WAN() string               { return "" }
func (*Extended) Setup() error              { return errors.New("extended_lab_requires_freebsd") }
func (*Extended) Cleanup() error            { return errors.New("extended_lab_requires_freebsd") }
func (*Extended) TCPNAT(byte, bool) error   { return errors.New("extended_lab_requires_freebsd") }
func (*Extended) Echo6(byte, bool) error    { return errors.New("extended_lab_requires_freebsd") }
