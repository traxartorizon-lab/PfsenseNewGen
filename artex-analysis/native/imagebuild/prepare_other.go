//go:build !freebsd || !amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import "os"

func Prepare() error                                { return ErrSource }
func Assemble(string) error                         { return ErrSource }
func MakeFilesystem(string) error                   { return ErrSource }
func ResumeFilesystem(string, string) error         { return ErrSource }
func ExportFilesystem(string, string, string) error { return ErrSource }
func ExportBuild(string, string, string) error      { return ErrSource }
func BuildLabImage(string) error                    { return ErrSource }
func ProbePHP(string) error                         { return ErrSource }
func ProbeCryptoBuild(string) error                 { return ErrSource }
func Lock() (*os.File, error)                       { return nil, ErrSource }
