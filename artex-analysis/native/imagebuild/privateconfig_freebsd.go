//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"io"
	"os"
	"syscall"
)

const maximumFactoryConfigurationBytes = 1 << 20

// Read back the private result of the native PHP writer. Do not repair it here:
// a writer that produces a public, linked or foreign-owned file must fail sealing.
func readPrivateFactoryConfiguration(root *os.Root) ([]byte, error) {
	const name = "cf/conf/config.xml"
	info, err := root.Lstat(name)
	if err != nil || !privateFactoryConfigurationInfo(info) {
		return nil, ErrSource
	}
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrSource
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) || !privateFactoryConfigurationInfo(opened) {
		return nil, ErrSource
	}
	data, err := io.ReadAll(io.LimitReader(file, maximumFactoryConfigurationBytes+1))
	if err != nil || int64(len(data)) != opened.Size() {
		return nil, ErrSource
	}
	current, err := root.Lstat(name)
	if err != nil || !os.SameFile(opened, current) || !privateFactoryConfigurationInfo(current) || current.Size() != opened.Size() {
		return nil, ErrSource
	}
	return data, nil
}

func privateFactoryConfigurationInfo(info os.FileInfo) bool {
	if info == nil || info.Mode() != 0600 || info.Size() <= 0 || info.Size() > maximumFactoryConfigurationBytes {
		return false
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	return ok && owner.Uid == 0 && owner.Nlink == 1
}
