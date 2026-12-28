//go:build !freebsd

// SPDX-License-Identifier: AGPL-3.0-only
//
package localinput

func ReadRootFile(string, int) ([]byte, error) { return nil, ErrUnsupportedPlatform }
func HashRootFile(string) (string, error)      { return "", ErrUnsupportedPlatform }

type Stream struct{}

func OpenStream(string) (*Stream, error)      { return nil, ErrUnsupportedPlatform }
func (*Stream) Close()                        {}
func (*Stream) Poll() ([][]byte, bool, error) { return nil, false, ErrUnsupportedPlatform }
