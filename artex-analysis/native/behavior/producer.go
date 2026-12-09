// SPDX-License-Identifier: AGPL-3.0-only
package behavior

import (
	"path/filepath"
	"strings"
)

// SecureProducer accepts only a root native syslogd whose explicit secure mode
// disables remote log reception. Matching text in a log line is not provenance.
func SecureProducer(process string) bool {
	fields := strings.Fields(process)
	if len(fields) < 3 || fields[0] != "0" || filepath.Base(fields[1]) != "syslogd" || fields[2] != "/usr/sbin/syslogd" {
		return false
	}
	secure := false
	for _, arg := range fields[3:] {
		if arg == "-a" || strings.HasPrefix(arg, "-a") {
			return false
		}
		if arg == "-s" || arg == "-ss" {
			secure = true
		}
	}
	return secure
}
