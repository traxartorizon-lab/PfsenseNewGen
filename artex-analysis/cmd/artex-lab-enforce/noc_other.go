//go:build !freebsd || !amd64

// SPDX-License-Identifier: AGPL-3.0-only
package main

import "errors"

func runNOC(bool) error   { return errors.New("noc_lab_requires_freebsd_amd64") }
func runNativeNOC() error { return errors.New("native_noc_lab_requires_freebsd_amd64") }
