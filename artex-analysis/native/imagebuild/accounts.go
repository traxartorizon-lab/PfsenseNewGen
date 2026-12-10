// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"bufio"
	"regexp"
	"strconv"
	"strings"
)

// Rebuild only system account metadata, locking every password. Never copy
// source password hashes, personal descriptions or interactive user accounts.
func SystemAccounts(master, groups string) (string, string, error) {
	if len(master) > 256<<10 || len(groups) > 256<<10 {
		return "", "", ErrSource
	}
	namePattern := regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,31}$`)
	users := map[string]bool{}
	var password, group strings.Builder
	root := false
	scanner := bufio.NewScanner(strings.NewReader(master))
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) != 10 || !namePattern.MatchString(fields[0]) {
			return "", "", ErrSource
		}
		uid, e := strconv.ParseUint(fields[2], 10, 32)
		gid, g := strconv.ParseUint(fields[3], 10, 32)
		if e != nil || g != nil {
			return "", "", ErrSource
		}
		if uid >= 1000 && uid != 65534 || uid == 0 && fields[0] != "root" && fields[0] != "toor" {
			continue
		}
		if users[fields[0]] {
			return "", "", ErrSource
		}
		users[fields[0]] = true
		home, shell := fields[8], "/usr/sbin/nologin"
		if fields[0] == "root" {
			if uid != 0 || gid != 0 {
				return "", "", ErrSource
			}
			root = true
			home = "/root"
			shell = "/etc/rc.initial"
		}
		if strings.ContainsAny(home, "\x00\r\n") {
			return "", "", ErrSource
		}
		password.WriteString(strings.Join([]string{fields[0], "*", fields[2], fields[3], "", "0", "0", fields[0], home, shell}, ":") + "\n")
	}
	if scanner.Err() != nil || !root {
		return "", "", ErrSource
	}
	seen := map[string]bool{}
	wheel := false
	scanner = bufio.NewScanner(strings.NewReader(groups))
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) != 4 || !namePattern.MatchString(fields[0]) {
			return "", "", ErrSource
		}
		gid, e := strconv.ParseUint(fields[2], 10, 32)
		if e != nil {
			return "", "", ErrSource
		}
		if gid >= 1000 && gid != 65534 {
			continue
		}
		if seen[fields[0]] {
			return "", "", ErrSource
		}
		seen[fields[0]] = true
		if fields[0] == "wheel" && gid == 0 {
			wheel = true
		}
		members := []string{}
		for _, member := range strings.Split(fields[3], ",") {
			if users[member] {
				members = append(members, member)
			}
		}
		group.WriteString(strings.Join([]string{fields[0], "*", fields[2], strings.Join(members, ",")}, ":") + "\n")
	}
	if scanner.Err() != nil || !wheel {
		return "", "", ErrSource
	}
	return password.String(), group.String(), nil
}
