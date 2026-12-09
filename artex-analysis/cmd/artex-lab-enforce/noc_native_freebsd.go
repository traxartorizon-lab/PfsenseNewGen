//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/labnet"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/labpf"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/noclocal"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/pfcontrol"
)

// Exercises the same native persistent aliases/rules used by defense mode, but
// only with synthetic documentation addresses on the owned TAP test network.
func runNativeNOC() error    { return runNativeNOCMode(false) }
func runNativeExpiry() error { return runNativeNOCMode(true) }
func runNativeNOCMode(expiry bool) (err error) {
	self, e := os.Executable()
	if e != nil || self != helperPath || os.Getuid() != 0 || os.Geteuid() != 0 {
		return errors.New("fixed_root_lab_installation_required")
	}
	policy, e := readTrusted(installDir+"/policy.json", 65536)
	if e != nil {
		return e
	}
	rules, e := readTrusted(installDir+"/eveconf.json", 65536)
	if e != nil {
		return e
	}
	fixture, e := readTrusted(installDir+"/eve.jsonl", 8*1024*1024)
	if e != nil {
		return e
	}
	pipeline, e := newPipeline(policy, rules, fixture)
	if e != nil {
		return e
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	store, e := noclocal.OpenDefenseStore()
	if e != nil {
		return e
	}
	defer store.Close()
	network := labnet.New(ctx)
	defer func() { err = errors.Join(err, network.Cleanup()) }()
	if e = network.Setup(); e != nil {
		return e
	}
	// The unassigned TAP has no production LAN pass rule. Install only the
	// existing fixed three-address ICMP test allowance, with both child block
	// tables empty. All tested denials must therefore come from native rules.
	allow, e := labpf.NewNativeAllowance(network.Interface())
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, allow.Cleanup(), allow.VerifyUnchangedMain()) }()
	if e = allow.Install(); e != nil {
		return e
	}
	backend, e := pfcontrol.New()
	if e != nil {
		return e
	}
	s := &nocLab{store: store, network: network, backend: backend, pipeline: pipeline, nativeMode: true}
	defer func() { err = errors.Join(err, s.stop()) }()
	if e = s.load(); e != nil {
		return e
	}
	if e = s.observe(time.Hour); e != nil {
		return e
	}
	if expiry {
		return s.expirySelftest(ctx)
	}
	if e = s.start(ctx); e != nil {
		return e
	}
	return s.selftest(ctx)
}
