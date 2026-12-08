// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPrefixPreflightRejectsOverlappingHostNetworks(t *testing.T) {
	for _, address := range []string{"203.0.113.9/32", "203.0.113.8/30", "203.0.112.1/23", "203.0.0.1/16", "0.0.0.0/0", "invalid"} {
		if !prefixConflict([]string{address}) {
			t.Fatalf("accepted overlap or unreadable scope: %s", address)
		}
	}
	if prefixConflict([]string{"127.0.0.1/8", "192.168.10.1/24", "fe80::1/64", "203.0.114.1/24"}) {
		t.Fatal("unrelated interfaces prevented isolation")
	}
}

func TestInitialTapDeviceAcceptsOnlyRootOrFreeBSDUucpCharacterNode(t *testing.T) {
	character := os.ModeDevice | os.ModeCharDevice | 0600
	for _, uid := range []uint32{0, 66} {
		if !initialTapDeviceAllowed(uid, character) {
			t.Fatal("official initial tuntap owner rejected")
		}
	}
	for _, uid := range []uint32{1, 65, 67, 65534} {
		if initialTapDeviceAllowed(uid, character) {
			t.Fatal("unexpected initial device owner accepted")
		}
	}
	for _, mode := range []os.FileMode{0600, os.ModeDevice | 0600, character | 0044, character | 0020, character | 0002, character | os.ModeSymlink, character | os.ModeSetuid} {
		if initialTapDeviceAllowed(66, mode) {
			t.Fatal("unsafe initial device mode accepted")
		}
	}
}

func TestNativePreventionThenRestrictedAnalysisProducesFreshPostReleaseRevision(t *testing.T) {
	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.FromSlash("../../../" + path))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	pipeline, err := newPipeline(read("config/lab.json"), read("config/suricata-lab.json"), read("fixtures/eve.synthetic.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	first, err := pipeline.observe(0, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 2 || first[0].Action == first[1].Action {
		t.Fatal("missing preventive direction")
	}
	for _, block := range first {
		released, err := pipeline.engine.Release(block.Action, block.IP, block.Revision, now)
		if err != nil || !released {
			t.Fatal("native release failed")
		}
	}
	analysisNow := time.Now().UTC()
	fresh, err := pipeline.analyzeFixture(context.Background(), analysisNow)
	if err != nil {
		t.Fatal(err)
	}
	for _, block := range fresh {
		if block.Revision <= first[0].Revision || block.EventID == first[0].EventID || block.EvidenceID == first[0].EvidenceID {
			t.Fatal("reapplied a replay instead of a fresh native revision")
		}
	}
	if _, err := pipeline.analyzeFixture(context.Background(), analysisNow); err == nil {
		t.Fatal("duplicate observation produced fresh intents")
	}
}

func TestCommandPipeCannotBypassOutputLimit(t *testing.T) {
	var output boundedBuffer
	reader := struct{ io.Reader }{strings.NewReader(strings.Repeat("x", outputLimit+1))}
	if _, err := io.Copy(&output, reader); err == nil || !output.overflow || output.data.Len() > outputLimit {
		t.Fatal("unbounded command pipe")
	}
}
