// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/bootfixture"
)

func main() {
	if len(os.Args) != 3 || os.Args[1] != "--build-lab-only" {
		fmt.Fprintln(os.Stderr, "use_build_lab_only_with_project_directory")
		os.Exit(64)
	}
	result, err := bootfixture.Build(os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if json.NewEncoder(os.Stdout).Encode(result) != nil {
		os.Exit(1)
	}
}
