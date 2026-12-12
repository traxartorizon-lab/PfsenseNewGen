//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package offlineinstall

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/trustedexec"
)

type bounded struct {
	bytes.Buffer
	maximum  int
	exceeded bool
}

func (b *bounded) Write(p []byte) (int, error) {
	n := len(p)
	if b.Len()+n > b.maximum {
		b.exceeded = true
		return 0, ErrInventory
	}
	return b.Buffer.Write(p)
}
func readCommand(program string, maximum int, args ...string) ([]byte, error) {
	if !trustedexec.Check(program) {
		return nil, ErrInventory
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin", "LC_ALL=C", "HOME=/root"}
	cmd.WaitDelay = time.Second
	out, diagnostic := &bounded{maximum: maximum}, &bounded{maximum: 4096}
	cmd.Stdout = out
	cmd.Stderr = diagnostic
	if cmd.Run() != nil || ctx.Err() != nil || out.exceeded || diagnostic.exceeded || diagnostic.Len() != 0 {
		return nil, ErrInventory
	}
	return out.Bytes(), nil
}

// NativeInventory executes only these fixed, read-only metadata commands. Two
// equal GEOM snapshots bracket the other reads; no disk node is opened.
func NativeInventory() (*Inventory, error) {
	if os.Geteuid() != 0 || os.Getuid() != 0 {
		return nil, ErrInventory
	}
	before, err := readCommand("/sbin/sysctl", maxXML, "-n", "kern.geom.confxml")
	if err != nil {
		return nil, err
	}
	disks, err := readCommand("/sbin/sysctl", 8192, "-n", "kern.disks")
	if err != nil {
		return nil, err
	}
	mounts, err := readCommand("/sbin/mount", 256<<10, "-p")
	if err != nil {
		return nil, err
	}
	swap, err := readCommand("/usr/sbin/swapinfo", 64<<10, "-k")
	if err != nil {
		return nil, err
	}
	boot, err := readCommand("/bin/kenv", 4096, "-q", "vfs.root.mountfrom")
	if err != nil {
		return nil, err
	}
	after, err := readCommand("/sbin/sysctl", maxXML, "-n", "kern.geom.confxml")
	if err != nil || !bytes.Equal(before, after) {
		return nil, ErrInventory
	}
	return Inspect(Facts{GEOMXML: before, KernelDisks: string(disks), Mounts: string(mounts), Swap: string(swap), BootRoot: string(boot)})
}
