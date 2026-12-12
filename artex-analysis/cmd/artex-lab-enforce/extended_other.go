//go:build !freebsd

// SPDX-License-Identifier: AGPL-3.0-only
package main

import "errors"

func runExtendedPF() error { return errors.New("extended_pf_lab_requires_freebsd") }
