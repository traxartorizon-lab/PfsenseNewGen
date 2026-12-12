// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/offlineinstall"
)

func main() {
	inventory := flag.Bool("inventory", false, "inspect disk metadata without opening disk devices")
	plan := flag.Bool("plan", false, "produce a read-only plan; never authorizes writing")
	disk := flag.String("disk", "", "whole disk name selected from the inventory")
	build := flag.String("build-id", "", "source factory build reference")
	image := flag.String("image-sha256", "", "source UFS image digest reference")
	tree := flag.String("tree-sha256", "", "source tree digest reference")
	flag.Parse()
	if flag.NArg() != 0 || *inventory == *plan || *inventory && (*disk != "" || *build != "" || *image != "" || *tree != "") {
		fmt.Fprintln(os.Stderr, "use_inventory_or_plan_with_source_reference; no_write_action_exists")
		os.Exit(64)
	}
	i, err := offlineinstall.NativeInventory()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var result any = i
	if *plan {
		p, e := offlineinstall.MakePlan(i, *disk, offlineinstall.Source{BuildID: *build, ImageSHA256: *image, TreeSHA256: *tree, ImageBytes: 4 << 30})
		if e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		result = p
	}
	if json.NewEncoder(os.Stdout).Encode(result) != nil {
		os.Exit(1)
	}
}
