// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func paths() []string {
	return []string{"-config", filepath.FromSlash("../../../config/lab.json"), "-source-config", filepath.FromSlash("../../../config/suricata-lab.json"), "-input", filepath.FromSlash("../../../fixtures/eve.synthetic.jsonl"), "-lab-envelopes", "-lab-retime"}
}
func rows(t *testing.T, b *bytes.Buffer) []map[string]json.RawMessage {
	t.Helper()
	out := []map[string]json.RawMessage{}
	for _, line := range strings.Split(strings.TrimSpace(b.String()), "\n") {
		var row map[string]json.RawMessage
		if json.Unmarshal([]byte(line), &row) != nil {
			t.Fatal("invalid JSONL")
		}
		out = append(out, row)
	}
	return out
}
func blocks(t *testing.T, row map[string]json.RawMessage) int {
	t.Helper()
	var body struct {
		ActiveBlocks []any `json:"activeBlocks"`
	}
	if json.Unmarshal(row["policy"], &body) != nil {
		t.Fatal("invalid snapshot")
	}
	return len(body.ActiveBlocks)
}
func TestNativeOfflineFlow(t *testing.T) {
	for _, test := range []struct {
		backend string
		want    int
	}{{"none", 3}, {"fixture", 5}} {
		var out bytes.Buffer
		args := append(paths(), "-analysis", test.backend)
		if err := run(args, strings.NewReader(""), &out); err != nil {
			t.Fatal(err)
		}
		data := rows(t, &out)
		if got := blocks(t, data[len(data)-1]); got != test.want {
			t.Fatalf("%s blocks=%d", test.backend, got)
		}
		for _, row := range data {
			if packet, ok := row["packet"]; ok && (bytes.Contains(packet, []byte("192.168.")) || bytes.Contains(packet, []byte("203.0.113."))) {
				t.Fatal("literal IP leaked into context")
			}
		}
	}
}
func TestRemoteBackendNeedsExactOptInAndCredentials(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("ARTEX_LLM_MODEL", "")
	for _, name := range []string{"fixture|openai", "none|fixture", "", "OPENAI"} {
		var out bytes.Buffer
		if run(append(paths(), "-analysis", name), strings.NewReader(""), &out) == nil {
			t.Fatal("invalid backend accepted")
		}
	}
	var out bytes.Buffer
	if err := run(append(paths(), "-analysis", "openai"), strings.NewReader(""), &out); err != nil {
		t.Fatal(err)
	}
	data := rows(t, &out)
	if blocks(t, data[len(data)-1]) != 3 || !bytes.Contains(out.Bytes(), []byte(`"type":"analysis_unavailable"`)) {
		t.Fatal("provider failure lost local policy")
	}
}
func TestRawChannelIdentityAndMalformedEnvelope(t *testing.T) {
	var out bytes.Buffer
	if run([]string{"-lab-retime"}, strings.NewReader(""), &out) == nil {
		t.Fatal("retiming enabled outside LAB")
	}
	if run(nil, strings.NewReader(""), &out) == nil {
		t.Fatal("raw channel identity missing")
	}
	data, err := os.ReadFile(filepath.FromSlash("../../../fixtures/eve.synthetic.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	first := strings.Split(string(data), "\n")[0]
	first = strings.Replace(first, `"receivedAt":`, `"channel":{},"receivedAt":`, 1)
	args := paths()
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "-input" {
			args[i+1] = "-"
		}
	}
	if run(args, strings.NewReader(first), &out) == nil {
		t.Fatal("duplicate envelope accepted")
	}
}

func TestCompactAndRawByteCap(t *testing.T) {
	var out bytes.Buffer
	if err := run(append(paths(), "-analysis", "fixture", "-compact"), strings.NewReader(""), &out); err != nil {
		t.Fatal(err)
	}
	var summary struct {
		ActiveBlocks   int    `json:"activeBlocks"`
		AnalysisStatus string `json:"analysisStatus"`
	}
	if json.Unmarshal(out.Bytes(), &summary) != nil || summary.ActiveBlocks != 5 || summary.AnalysisStatus != "accepted" {
		t.Fatal("incorrect compact summary")
	}
	args := paths()
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "-input" {
			args[i+1] = "-"
		}
	}
	out.Reset()
	data := strings.Repeat("\r\n", 4*1024*1024) + "INVALID_AFTER_CAP"
	if err := run(args, strings.NewReader(data), &out); err == nil || err.Error() != "input_limit_reached" {
		t.Fatalf("raw CRLF cap bypass: %v", err)
	}
}
