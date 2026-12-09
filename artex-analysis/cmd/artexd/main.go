// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"flag"
	"fmt"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/daemon"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/update"
	"os"
)

func main() {
	check := flag.Bool("check", false, "validate native configuration without applying containment")
	serve := flag.Bool("serve", false, "run the explicitly enabled local defensive collector")
	supervise := flag.Bool("supervise", false, "supervise the fixed local defensive worker and expiry recovery")
	install := flag.Bool("install", false, "install an approved signed integration release")
	upgrade := flag.Bool("update", false, "update the integration without changing firmware")
	verify := flag.Bool("verify-release", false, "verify signed local artifacts without installation")
	expire := flag.Bool("expire-once", false, "remove expired owned effects without running analysis")
	recover := flag.Bool("recover", false, "recover an interrupted local integration transaction")
	rollback := flag.Bool("rollback", false, "restore the previous local integration version")
	manifest := flag.String("manifest", "", "local signed manifest")
	signature := flag.String("signature", "", "local detached signature")
	payload := flag.String("payload", "", "local bounded release archive")
	flag.Parse()
	actions := []bool{*check, *serve, *supervise, *install, *upgrade, *verify, *expire, *recover, *rollback}
	count := 0
	for _, selected := range actions {
		if selected {
			count++
		}
	}
	paths := update.InputPaths{Manifest: *manifest, Signature: *signature, Payload: *payload}
	needsInputs := *install || *upgrade || *verify
	if flag.NArg() != 0 || count != 1 || (!needsInputs && paths != (update.InputPaths{})) ||
		(needsInputs && (*manifest == "" || *signature == "" || *payload == "")) {
		fmt.Fprintln(os.Stderr, "use_exactly_one_action_with_its_arguments")
		os.Exit(64)
	}
	var err error
	if *supervise {
		err = daemon.Supervise()
	} else if *expire {
		err = daemon.ExpireOnce()
		if err == nil {
			fmt.Println("owned_effects_expired; analysis_not_started; new_blocks_not_admitted")
		}
	} else if *check || *serve {
		err = daemon.Run(*check)
	} else {
		action := "install"
		if *upgrade {
			action = "update"
		}
		if *recover {
			action = "recover"
		}
		if *rollback {
			action = "rollback"
		}
		if *verify {
			action = "verify"
		}
		err = update.RunNative(action, paths)
		if err == nil {
			if *verify {
				fmt.Println("signed_release_integrity_verified; production_approval_required_for_install; no_files_changed")
			} else {
				fmt.Println("integration_files_verified; runtime_not_started; native_firmware_unchanged")
			}
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "native_runtime_unavailable")
		os.Exit(1)
	}
}
