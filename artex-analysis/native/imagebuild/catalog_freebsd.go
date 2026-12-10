//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"context"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/trustedexec"
	"io"
	"os/exec"
	"time"
)

func packageCatalog() ([]byte, error) {
	return packageCatalogAt("")
}
func packageCatalogAt(database string) ([]byte, error) {
	if !trustedexec.Check("/usr/local/sbin/pkg") {
		return nil, ErrSource
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	args := []string{"-o", "PKG_ENABLE_PLUGINS=false"}
	if database != "" {
		if !trustedParents(database, map[string]bool{}) {
			return nil, ErrSource
		}
		args = append(args, "-o", "PKG_DBDIR="+database)
	}
	args = append(args, "query", "-a", "%Fp|%Fs")
	cmd := exec.CommandContext(ctx, "/usr/local/sbin/pkg", args...)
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
