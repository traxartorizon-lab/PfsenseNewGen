//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func fixtureTar(t *testing.T, name string, kind byte, link string) []byte {
	t.Helper()
	var data bytes.Buffer
	writer := tar.NewWriter(&data)
	header := &tar.Header{Name: name, Mode: 0644, Typeflag: kind, Linkname: link}
	if kind == tar.TypeReg {
		header.Size = 4
	}
	if writer.WriteHeader(header) != nil {
		t.Fatal("fixture_header")
	}
	if kind == tar.TypeReg {
		writer.Write([]byte("test"))
	}
	if writer.Close() != nil {
		t.Fatal("fixture_close")
	}
	return data.Bytes()
}

func TestBaseArchiveRefusesTraversalAbsoluteAndDevices(t *testing.T) {
	for _, name := range []string{"../outside", "/etc/master.passwd", "bin/../../outside", "bin\\escape"} {
		if _, err := archiveName(name); err == nil {
			t.Fatal("archive_escape_accepted")
		}
	}
	for _, kind := range []byte{tar.TypeChar, tar.TypeBlock, tar.TypeFifo} {
		directory := t.TempDir()
		root, err := os.OpenRoot(directory)
		if err != nil {
			t.Fatal(err)
		}
		_, err = extractBaseTar(bytes.NewReader(fixtureTar(t, "bin/device", kind, "")), root)
		root.Close()
		if err == nil {
			t.Fatal("special_device_accepted")
		}
	}
}

func TestBaseArchiveExcludesPasswordsAndRejectsHiddenTrailer(t *testing.T) {
	directory := t.TempDir()
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, err = extractBaseTar(bytes.NewReader(fixtureTar(t, "etc/master.passwd", tar.TypeReg, "")), root); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Lstat(filepath.Join(directory, "etc/master.passwd")); !os.IsNotExist(err) {
		t.Fatal("password_database_copied")
	}
	payload := append(fixtureTar(t, "bin/benign", tar.TypeReg, ""), []byte("hidden")...)
	if _, err = extractBaseTar(bytes.NewReader(payload), root); err == nil {
		t.Fatal("hidden_tar_content_accepted")
	}
}

func TestNativeBaseArchiveExtractsVerifiedRegularFile(t *testing.T) {
	directory := t.TempDir()
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, err = extractBaseTar(bytes.NewReader(fixtureTar(t, "bin/benign", tar.TypeReg, "")), root); err != nil {
		t.Fatal("valid_base_tar_rejected")
	}
	data, err := os.ReadFile(filepath.Join(directory, "bin/benign"))
	if err != nil || string(data) != "test" {
		t.Fatal("base_file_content")
	}
}
