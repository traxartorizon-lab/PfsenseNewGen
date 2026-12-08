//go:build freebsd

// SPDX-License-Identifier: AGPL-3.0-only
package labpf

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"time"
)

func New(iface string) (*Adapter, error) {
	if os.Geteuid() != 0 || !ifacePattern.MatchString(iface) {
		return nil, atStage("interface_guard", ErrScope)
	}
	unlock, err := acquireLock(lockPath)
	if err != nil {
		return nil, atStage("lock", err)
	}
	index := 0
	guard := func() error {
		if os.Geteuid() != 0 {
			return ErrScope
		}
		device, err := net.InterfaceByName(iface)
		if err != nil || device.Flags&net.FlagUp == 0 || index != 0 && device.Index != index {
			return ErrScope
		}
		addresses, err := device.Addrs()
		if err != nil {
			return ErrScope
		}
		found := false
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err == nil && prefix.Addr().String() == HostIP {
				found = true
			}
		}
		if !found {
			return ErrScope
		}
		index = device.Index
		return nil
	}
	adapter, err := newWithRunner(iface, execRunner{}, guard)
	if err != nil {
		unlock()
		return nil, err
	}
	adapter.releaseLock = unlock
	return adapter, nil
}

type execRunner struct{}

func (execRunner) run(args []string, input []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "/sbin/pfctl", args...)
	command.WaitDelay = time.Second
	command.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin", "LC_ALL=C", "LANG=C"}
	command.Stdin = bytes.NewReader(input)
	budget := &outputBudget{}
	stdout, stderr := &boundedOutput{budget: budget}, &boundedOutput{budget: budget}
	command.Stdout, command.Stderr = stdout, stderr
	err := command.Run()
	if budget.exceeded {
		return nil, ErrOutputLimit
	}
	if err != nil {
		var exit *exec.ExitError
		if ctx.Err() == nil && errors.As(err, &exit) && absentChildQuery(args, stdout.data.Bytes(), stderr.data.Bytes()) {
			return nil, nil
		}
		return nil, errors.Join(ErrPF, ctx.Err())
	}
	return stdout.data.Bytes(), nil
}
