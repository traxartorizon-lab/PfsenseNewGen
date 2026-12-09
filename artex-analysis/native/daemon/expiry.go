// SPDX-License-Identifier: AGPL-3.0-only
package daemon

// ExpireOnce runs the constrained removal-only recovery path, never the model,
// source collector, new admission or web server. It acquires the runtime lock.
func ExpireOnce() error { return platformExpireOnce() }
