//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package pfcontrol

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/noclocal"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
)

func trustedExecutable(path string) bool {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	current := "/"
	for i := -1; i < len(parts); i++ {
		if i >= 0 {
			current = filepath.Join(current, parts[i])
		}
		info, err := os.Lstat(current)
		if err != nil {
			return false
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || info.Mode().Perm()&0022 != 0 || info.Mode()&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid) != 0 {
			return false
		}
		if i == len(parts)-1 {
			return info.Mode().IsRegular() && st.Nlink == 1
		}
		if !info.IsDir() {
			return false
		}
	}
	return false
}
func platformBackend() (*Backend, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 || !trustedExecutable("/usr/local/bin/php") || !trustedExecutable("/usr/local/pkg/artex_pf.php") || !trustedExecutable("/sbin/pfctl") {
		return nil, ErrScope
	}
	return &Backend{read: noclocal.ReadDefenseState, call: nativeCall}, nil
}

type output struct {
	data     bytes.Buffer
	exceeded bool
}

func (b *output) Write(p []byte) (int, error) {
	if b.data.Len()+len(p) > 8192 {
		b.exceeded = true
		return len(p), nil
	}
	return b.data.Write(p)
}
func nativeCall(operation string) error {
	if operation != "sync" && operation != "verify" && operation != "expire" {
		return ErrScope
	}
	if !trustedExecutable("/usr/local/bin/php") || !trustedExecutable("/usr/local/pkg/artex_pf.php") {
		return ErrScope
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	request, _ := json.Marshal(map[string]string{"operation": operation})
	cmd := exec.CommandContext(ctx, "/usr/local/bin/php", "/usr/local/pkg/artex_pf.php")
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(request)
	cmd.WaitDelay = time.Second
	var stdout, stderr output
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if cmd.Run() != nil || ctx.Err() != nil || stdout.exceeded || stderr.exceeded {
		return ErrBackend
	}
	var response struct {
		OK             bool   `json:"ok"`
		KernelVerified bool   `json:"kernelVerified"`
		Aliases        int    `json:"aliases"`
		Mode           string `json:"mode"`
	}
	if safejson.Decode(stdout.data.Bytes(), &response, 8192, false) != nil || !response.OK || !response.KernelVerified || response.Aliases != 3 || response.Mode != "defense" {
		return ErrBackend
	}
	return nil
}
