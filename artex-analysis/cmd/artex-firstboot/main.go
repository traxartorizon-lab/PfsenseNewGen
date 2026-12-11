// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"fmt"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/imageidentity"
	"os"
	"runtime"
	"time"
)

func main() {
	if len(os.Args) != 2 || os.Args[1] != "--initialize" && os.Args[1] != "--is-pending" {
		fmt.Fprintln(os.Stderr, "use_initialize_only_from_the_image_early_boot_hook")
		os.Exit(64)
	}
	if runtime.GOOS != "freebsd" || runtime.GOARCH != "amd64" || os.Getuid() != 0 || os.Geteuid() != 0 {
		os.Exit(77)
	}
	if os.Args[1] == "--is-pending" {
		pending, err := imageidentity.Pending()
		if err != nil {
			fmt.Fprintln(os.Stderr, imageidentity.FailureCode(err))
			os.Exit(77)
		}
		if !pending {
			os.Exit(1)
		}
		return
	}
	if err := imageidentity.Initialize(); err != nil {
		fmt.Fprintln(os.Stderr, imageidentity.FailureCode(err), "boot_stopped_before_network_configuration")
	}
	// Never return to a boot parent that still has the pre-initialization XML.
	for {
		time.Sleep(time.Minute)
	}
}
