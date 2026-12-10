//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"context"
	"io"
	"os/exec"
	"time"
)

func packageCatalog() ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/local/sbin/pkg", "query", "-a", "%Fp|%Fs")
	cmd.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin", "LC_ALL=C"}
	cmd.Dir = "/"
	var output capped
	cmd.Stdout, cmd.Stderr = &output, io.Discard
	cmd.WaitDelay = time.Second
	if cmd.Run() != nil || output.exceeded {
		return nil, ErrSource
	}
	return output.Bytes(), nil
}
