// SPDX-License-Identifier: AGPL-3.0-only
package daemon

// Supervise is a foreground service. Native daemon(8) supplies boot startup and
// an outer restart boundary; neither accepts model-selected process arguments.
func Supervise() error { return platformSupervise() }
