//go:build !freebsd || !amd64

// SPDX-License-Identifier: AGPL-3.0-only
package main

import "errors"

func runCollectorSource() error { return errors.New("isolated_freebsd_lab_required") }
