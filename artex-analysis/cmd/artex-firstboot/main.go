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
	if len(os.Args) != 2 || os.Args[1] != "--initialize" {
		fmt.Fprintln(os.Stderr, "use_initialize_only_from_the_image_early_boot_hook")
		os.Exit(64)
	}
	if runtime.GOOS != "freebsd" || runtime.GOARCH != "amd64" || os.Getuid() != 0 || os.Geteuid() != 0 {
		os.Exit(77)
	}
	if imageidentity.Initialize() != nil {
		fmt.Fprintln(os.Stderr, "image_identity_not_ready; boot_stopped_before_network_configuration")
	}
	// Never return to a boot parent that still has the pre-initialization XML.
	for {
		time.Sleep(time.Minute)
	}
}
