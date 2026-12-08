//go:build !freebsd

// SPDX-License-Identifier: AGPL-3.0-only
package main

import "errors"

func runLab() (proof, error) {
	return proof{}, errors.New("freebsd_required")
}
