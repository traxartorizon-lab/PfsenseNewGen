//go:build !freebsd || !amd64

// SPDX-License-Identifier: AGPL-3.0-only
package sensor

import (
	"context"
	"time"
)

func readSettings() ([]byte, error) { return nil, ErrDisabled }
func checkNative(context.Context, Settings, string) health {
	return health{State: "sensor_platform_unsupported", At: time.Now().UTC()}
}
