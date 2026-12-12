// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"fmt"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/imagebuild"
	"os"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--sanitize-installer-accounts" {
		if imagebuild.SanitizeInstallerAccounts(os.Stdin, os.Stdout) != nil {
			fmt.Fprintln(os.Stderr, "invalid_installer_account_template")
			os.Exit(1)
		}
		return
	}
	valid := len(os.Args) == 2 && os.Args[1] == "--prepare-tree" || len(os.Args) == 3 && (os.Args[1] == "--assemble-lab-tree" || os.Args[1] == "--make-lab-filesystem" || os.Args[1] == "--build-lab-image" || os.Args[1] == "--probe-lab-php" || os.Args[1] == "--probe-lab-crypto-build") || len(os.Args) == 4 && os.Args[1] == "--resume-lab-filesystem" || len(os.Args) == 5 && (os.Args[1] == "--export-lab-filesystem" || os.Args[1] == "--export-lab-build")
	if !valid {
		fmt.Fprintln(os.Stderr, "use_fixed_factory_builder_actions")
		os.Exit(64)
	}
	lock, err := imagebuild.Lock()
	if err != nil {
		fmt.Fprintln(os.Stderr, "image_builder_busy_or_unsafe")
		os.Exit(1)
	}
	defer lock.Close()
	if len(os.Args) == 3 && os.Args[1] == "--probe-lab-crypto-build" {
		if err := imagebuild.ProbeCryptoBuild(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 5 && os.Args[1] == "--export-lab-build" {
		if err := imagebuild.ExportBuild(os.Args[2], os.Args[3], os.Args[4]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 5 && os.Args[1] == "--export-lab-filesystem" {
		if err := imagebuild.ExportFilesystem(os.Args[2], os.Args[3], os.Args[4]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 4 && os.Args[1] == "--resume-lab-filesystem" {
		if err := imagebuild.ResumeFilesystem(os.Args[2], os.Args[3]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "--probe-lab-php" {
		if err := imagebuild.ProbePHP(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "--build-lab-image" {
		if err := imagebuild.BuildLabImage(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "--make-lab-filesystem" {
		if err := imagebuild.MakeFilesystem(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "--assemble-lab-tree" {
		if err := imagebuild.Assemble(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 2 || os.Args[1] != "--prepare-tree" {
		fmt.Fprintln(os.Stderr, "use_prepare_tree_on_owned_offline_builder")
		os.Exit(64)
	}
	if imagebuild.Prepare() != nil {
		fmt.Fprintln(os.Stderr, "factory_source_verification_failed; no_image_created")
		os.Exit(1)
	}
}
