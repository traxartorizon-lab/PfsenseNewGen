// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"

	"os"
	"path/filepath"

	"testing"
	"time"
)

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
