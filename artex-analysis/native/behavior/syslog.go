// SPDX-License-Identifier: AGPL-3.0-only
package behavior

import (
	"fmt"
	"regexp"
	"time"
)

var bsdPrefix = regexp.MustCompile(`^([A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2}:[0-9]{2}) [A-Za-z0-9_.-]{1,253} filterlog(?:\[[0-9]{1,7}\])?: (.+)$`)

// ParseLocalLine is for the fixed, protected native file only. A matching prefix
// does not authenticate a remote syslog sender or an arbitrary uploaded file.
// Old backlog, future timestamps and alternate program names are rejected.
func ParseLocalLine(line string, now time.Time) (Record, time.Time, error) {
	if len(line) > 4096 {
		return Record{}, time.Time{}, ErrRecord
	}
	matches := bsdPrefix.FindStringSubmatch(line)
	if matches == nil {
		return Record{}, time.Time{}, ErrRecord
	}
	at, err := time.ParseInLocation("2006 Jan _2 15:04:05", fmt.Sprintf("%04d %s", now.Year(), matches[1]), now.Location())
	if err != nil {
		return Record{}, time.Time{}, ErrRecord
	}
	// Accommodate the yearless BSD timestamp over New Year's midnight only.
	if at.After(now.Add(180 * 24 * time.Hour)) {
		at = at.AddDate(-1, 0, 0)
	}
	if at.Before(now.Add(-5*time.Second)) || at.After(now.Add(time.Second)) {
		return Record{}, time.Time{}, ErrRecord
	}
	record, err := ParseCSV(matches[2])
	return record, at, err
}
