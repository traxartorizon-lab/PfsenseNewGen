//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/behavior"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func trusted(path string) bool {
	return trustedResource(path, false)
}
func trustedResource(path string, directory bool) bool {
	current := "/"
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return false
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || info.Mode().Perm()&0022 != 0 || info.Mode()&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid) != 0 {
			return false
		}
		if i == len(parts)-1 {
			return directory && info.IsDir() || !directory && info.Mode().IsRegular() && stat.Nlink == 1
		}
		if !info.IsDir() {
			return false
		}
	}
	return false
}

type bounded struct {
	data     bytes.Buffer
	limit    int
	exceeded bool
}

func (b *bounded) Write(p []byte) (int, error) {
	if b.data.Len()+len(p) > b.limit {
		b.exceeded = true
		return len(p), nil
	}
	return b.data.Write(p)
}
func configuration() (Config, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 || !trusted("/usr/local/bin/php") || !trusted("/usr/local/pkg/artex_config.php") {
		return Config{}, ErrRuntime
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/local/bin/php", "/usr/local/pkg/artex_config.php")
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin", "LC_ALL=C"}
	cmd.WaitDelay = time.Second
	output, diagnostic := &bounded{limit: 65536}, &bounded{limit: 4096}
	cmd.Stdout = output
	cmd.Stderr = diagnostic
	if cmd.Run() != nil || ctx.Err() != nil || output.exceeded || diagnostic.exceeded {
		return Config{}, ErrRuntime
	}
	return ParseConfig(output.data.Bytes())
}
func platformRun(check bool) error {
	progress, err := supervisedChild()
	if err != nil {
		return err
	}
	defer progress.close()
	cfg, err := configuration()
	if err != nil {
		return err
	}
	if check {
		if json.NewEncoder(os.Stdout).Encode(map[string]any{"status": "configuration_verified", "mode": cfg.Mode, "enabled": cfg.Enabled, "profile": cfg.Profile, "detector": "local_rules", "externalAI": false, "firewallModified": false, "trustedLogProducer": behavior.NativeProducerSecure()}) != nil {
			return ErrRuntime
		}
		return nil
	}
	return serve(cfg, progress)
}
