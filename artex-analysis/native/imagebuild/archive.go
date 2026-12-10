// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"archive/tar"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strings"
	"unicode"
)

var archiveFlagsPattern = regexp.MustCompile(`^[a-z]+(?:,[a-z]+)*$`)

func archiveName(name string) (string, error) {
	for strings.HasPrefix(name, "./") {
		name = strings.TrimPrefix(name, "./")
	}
	name = strings.TrimSuffix(name, "/")
	if name == "." || name == "" {
		return ".", nil
	}
	if strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\\\x00\r\n") || len(name) > 1024 {
		return "", ErrSource
	}
	for _, character := range name {
		if unicode.IsControl(character) {
			return "", ErrSource
		}
	}
	for _, part := range strings.Split(name, "/") {
		if part == ".." || part == "" {
			return "", ErrSource
		}
	}
	if path.Clean(name) != name {
		return "", ErrSource
	}
	return name, nil
}

func archiveMode(value int64) os.FileMode {
	mode := os.FileMode(value & 0777)
	if value&04000 != 0 {
		mode |= os.ModeSetuid
	}
	if value&02000 != 0 {
		mode |= os.ModeSetgid
	}
	if value&01000 != 0 {
		mode |= os.ModeSticky
	}
	return mode
}

// Extract only into a private os.Root. No absolute path, traversal, special
// device or write through an escaping symlink is accepted. Archive bytes must
// already match the package digest before this function is called.
func extractBaseTar(input io.Reader, root *os.Root, flagMaps ...map[string]string) (count int, result error) {
	reader := tar.NewReader(input)
	lastName := "header"
	defer func() {
		if result != nil {
			result = fmt.Errorf("%w: archive_entry_%d_%s", ErrSource, count, lastName)
		}
	}()
	var expanded int64
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return count, ErrSource
		}
		if header.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		name, err := archiveName(header.Name)
		if err != nil {
			return count, err
		}
		if name == "." {
			continue
		}
		lastName = name
		if value := header.PAXRecords["SCHILY.fflags"]; value != "" && len(flagMaps) > 0 {
			if len(value) > 128 || !archiveFlagsPattern.MatchString(value) {
				return count, ErrSource
			}
			flagMaps[0][name] = value
		}
		count++
		if count%5000 == 0 {
			fmt.Fprintln(os.Stdout, "factory_base_entries_verified", count)
		}
		if count > 100000 || header.Size < 0 || header.Size > 256<<20 || header.Uid < 0 || header.Gid < 0 {
			return count, ErrSource
		}
		expanded += header.Size
		if expanded > 4<<30 {
			return count, ErrSource
		}
		if header.Typeflag == tar.TypeDir {
			if root.MkdirAll(name, 0755) != nil || root.Chown(name, header.Uid, header.Gid) != nil || root.Chmod(name, archiveMode(header.Mode)) != nil {
				return count, ErrSource
			}
			continue
		}
		if Excluded("/" + name) {
			continue
		}
		if root.MkdirAll(path.Dir(name), 0755) != nil {
			return count, ErrSource
		}
		switch header.Typeflag {
		case tar.TypeReg, tar.TypeRegA:
			file, e := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if e != nil {
				return count, ErrSource
			}
			n, e := io.Copy(file, reader)
			ok := e == nil && n == header.Size && file.Chown(header.Uid, header.Gid) == nil && file.Chmod(archiveMode(header.Mode)) == nil && file.Sync() == nil
			closed := file.Close() == nil
			if !ok || !closed {
				return count, ErrSource
			}
		case tar.TypeSymlink:
			if header.Linkname == "" || strings.ContainsRune(header.Linkname, 0) || root.Symlink(header.Linkname, name) != nil || root.Lchown(name, header.Uid, header.Gid) != nil {
				return count, ErrSource
			}
		case tar.TypeLink:
			target, e := archiveName(header.Linkname)
			if e != nil || target == "." || Excluded("/"+target) || root.Link(target, name) != nil {
				return count, ErrSource
			}
		default:
			return count, ErrSource
		}
	}
	// Only zero padding may follow the authenticated tar's end markers.
	var buffer [32768]byte
	tail := 0
	for {
		n, e := input.Read(buffer[:])
		tail += n
		if tail > 1<<20 {
			return count, ErrSource
		}
		for _, b := range buffer[:n] {
			if b != 0 {
				return count, ErrSource
			}
		}
		if e == io.EOF {
			break
		}
		if e != nil {
			return count, ErrSource
		}
	}
	return count, nil
}
