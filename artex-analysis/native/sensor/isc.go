// SPDX-License-Identifier: AGPL-3.0-only
package sensor

import (
	"errors"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
	"time"
)

// Tokenize control syntax, ignoring comments and never interpreting quoted
// client-supplied strings as server lease state. Nested event hooks are skipped.
func iscTokens(data []byte) ([]string, error) {
	out := []string{}
	for i := 0; i < len(data); {
		if len(out) > 262144 {
			return nil, errors.New("lease_snapshot_capacity")
		}
		c := data[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		if c == '#' {
			for i < len(data) && data[i] != '\n' {
				i++
			}
			continue
		}
		if c == '"' {
			i++
			closed := false
			for i < len(data) {
				if data[i] == '\\' {
					i += 2
					continue
				}
				if data[i] == '"' {
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, errors.New("invalid_isc_quotes")
			}
			out = append(out, "<quoted>")
			continue
		}
		if c == '{' || c == '}' || c == ';' {
			out = append(out, string(c))
			i++
			continue
		}
		start := i
		for i < len(data) {
			c = data[i]
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '{' || c == '}' || c == ';' || c == '"' || c == '#' {
				break
			}
			i++
		}
		if i-start < 1 || i-start > 256 {
			return nil, errors.New("invalid_isc_token")
		}
		out = append(out, string(data[start:i]))
	}
	return out, nil
}
func parseISC(data []byte, now time.Time) (map[string]policy.Binding, error) {
	tokens, err := iscTokens(data)
	if err != nil {
		return nil, err
	}
	current := map[string]policy.Binding{}
	for i := 0; i < len(tokens); {
		if tokens[i] != "lease" {
			if tokens[i] == "{" || tokens[i] == "}" {
				return nil, errors.New("invalid_isc_structure")
			}
			i++
			continue
		}
		if i+2 >= len(tokens) || tokens[i+2] != "{" {
			return nil, errors.New("invalid_isc_lease")
		}
		ip := tokens[i+1]
		delete(current, ip)
		i += 3
		depth := 1
		fields := map[string][]string{}
		for i < len(tokens) && depth > 0 {
			if tokens[i] == "{" {
				depth++
				i++
				continue
			}
			if tokens[i] == "}" {
				depth--
				i++
				continue
			}
			if depth != 1 {
				i++
				continue
			}
			start := i
			for i < len(tokens) && tokens[i] != ";" && tokens[i] != "{" && tokens[i] != "}" {
				i++
			}
			if i >= len(tokens) {
				return nil, errors.New("invalid_isc_structure")
			}
			if tokens[i] != ";" {
				continue
			}
			statement := tokens[start:i]
			i++
			if len(statement) == 0 {
				continue
			}
			key := statement[0]
			if key == "binding" || key == "starts" || key == "ends" || key == "hardware" {
				if fields[key] != nil {
					return nil, errors.New("duplicate_isc_field")
				}
				fields[key] = statement
			}
		}
		if depth != 0 {
			return nil, errors.New("invalid_isc_structure")
		}
		state := fields["binding"]
		if len(state) != 3 || state[1] != "state" || state[2] != "active" {
			continue
		}
		hardware, start, end := fields["hardware"], fields["starts"], fields["ends"]
		if len(hardware) != 3 || hardware[1] != "ethernet" || len(start) != 4 || len(end) != 4 {
			continue
		}
		from, e := time.ParseInLocation("2006/01/02 15:04:05", start[2]+" "+start[3], time.UTC)
		until, x := time.ParseInLocation("2006/01/02 15:04:05", end[2]+" "+end[3], time.UTC)
		if e != nil || x != nil || !until.After(now) {
			continue
		}
		b, err := binding(ip, hardware[2], from, until, now)
		if err != nil {
			return nil, err
		}
		current[b.IP] = b
	}
	return current, nil
}
