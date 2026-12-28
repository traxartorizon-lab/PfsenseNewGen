// SPDX-License-Identifier: AGPL-3.0-only
package behavior

import (
	"context"
	"encoding/json"
	"fmt"
	analysis "github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
	"os"
	"strings"
	"testing"
	"time"
)

func logLine(port int) string {
	return fmt.Sprintf("5,,,1000000103,hn0,match,block,in,4,0x0,,64,42,0,DF,6,tcp,60,203.0.113.9,192.168.1.20,55555,%d,0,S,1,,65535,,", port)
}

func TestFixtureProbeCannotWidenToUploadOrLANQuarantine(t *testing.T) {
	data, err := os.ReadFile("../../../config/lab.json")
	if err != nil {
		t.Fatal(err)
	}
	var cfg policy.Config
	if json.Unmarshal(data, &cfg) != nil {
		t.Fatal("fixture")
	}
	cfg.Collectors["pf-local"] = []string{"external_probe"}
	engine, err := policy.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	detector, err := NewDetector(engine, analysis.NewAnalyzer(analysis.NewStatisticalProvider()), map[string]string{"hn0": "wan"})
	if err != nil {
		t.Fatal(err)
	}
	r, _ := ParseCSV(logLine(80))
	now := time.Now().UTC()
	blocks, risk, err := detector.Probe(context.Background(), Signal{Source: r.Source, Interface: r.Interface, SignatureID: analysis.SignalPortDiversity, Count: 12, ObservedAt: now})
	if err != nil || risk != "high" || len(blocks) != 1 || blocks[0].Action != "block_source" || blocks[0].IP != r.Source.String() {
		t.Fatal(blocks, risk, err)
	}
	expiry, err := time.Parse(time.RFC3339Nano, blocks[0].ExpiresAt)
	if err != nil || expiry.After(now.Add(61*time.Second)) {
		t.Fatal("one-way evidence created long containment")
	}
	r.Source = r.Destination
	if _, _, err := detector.Probe(context.Background(), Signal{Source: r.Source, Interface: r.Interface, SignatureID: analysis.SignalPortDiversity, Count: 12, ObservedAt: time.Now().UTC()}); err == nil {
		t.Fatal("LAN source accepted as external")
	}
}

func TestOfflineLocalRuleNeedsStrongFreshWANProof(t *testing.T) {
	data, _ := os.ReadFile("../../../config/lab.json")
	var cfg policy.Config
	_ = json.Unmarshal(data, &cfg)
	cfg.Collectors["pf-local"] = []string{"external_probe"}
	engine, _ := policy.New(cfg)
	d, err := NewDetector(engine, nil, map[string]string{"hn0": "wan"})
	if err != nil {
		t.Fatal(err)
	}
	r, _ := ParseCSV(logLine(80))
	s := Signal{Source: r.Source, Interface: r.Interface, SignatureID: analysis.SignalPortDiversity, Count: 11, ObservedAt: time.Now().UTC()}
	if b, _, err := d.ProbeLocal(s); err != nil || len(b) != 0 {
		t.Fatal("weak evidence contained")
	}
	s.Count = 12
	b, risk, err := d.ProbeLocal(s)
	if err != nil || risk != "high" || len(b) != 1 || b[0].Action != "block_source" || !strings.HasPrefix(b[0].EvidenceID, "local-pf-") {
		t.Fatal("offline local rule", b, risk, err)
	}
	if again, _, err := d.ProbeLocal(s); err != nil || len(again) != 0 {
		t.Fatal("same proof replay renewed containment", again, err)
	}
	s.ObservedAt = time.Now().Add(-6 * time.Second)
	if _, _, err = d.ProbeLocal(s); err == nil {
		t.Fatal("stale proof contained")
	}
	if _, _, err = d.Probe(context.Background(), s); err != analysis.ErrProviderUnavailable {
		t.Fatal("offline inference falsely available")
	}
}

func TestNativeLogFreshnessAndProgramBoundary(t *testing.T) {
	now := time.Date(2026, 12, 8, 23, 0, 0, 0, time.UTC)
	good := "Dec  8 23:00:00 pfSense.home.arpa filterlog[123]: " + logLine(80)
	if _, at, err := ParseLocalLine(good, now); err != nil || !at.Equal(now) {
		t.Fatal(at, err)
	}
	for _, bad := range []string{strings.Replace(good, "23:00:00", "22:59:54", 1), strings.Replace(good, "23:00:00", "23:00:02", 1), strings.Replace(good, "filterlog[123]", "otherapp[123]", 1), "message with injected " + good, good + "\n"} {
		if _, _, err := ParseLocalLine(bad, now); err == nil {
			t.Fatal("untrusted/stale log prefix accepted")
		}
	}
	jan := time.Date(2027, 1, 1, 0, 0, 1, 0, time.UTC)
	if _, at, err := ParseLocalLine("Dec 31 23:59:59 pfSense filterlog: "+logLine(80), jan); err != nil || at.Year() != 2026 {
		t.Fatal("year boundary", at, err)
	}
}
func TestDeniedMetadataAndBoundedWindows(t *testing.T) {
	now := time.Date(2026, 12, 8, 23, 0, 0, 0, time.UTC)
	w := NewWindow()
	for i := 1; i <= 12; i++ {
		r, err := ParseCSV(logLine(i))
		if err != nil {
			t.Fatal(err)
		}
		s, err := w.Add(r, now.Add(time.Duration(i)*time.Millisecond))
		if err != nil {
			t.Fatal(err)
		}
		if (s != nil) != (i == 5 || i == 12) {
			t.Fatalf("unexpected signal at %d: %v", i, s)
		}
	}
	for _, bad := range []string{strings.Replace(logLine(80), ",block,", ",pass,", 1), strings.Replace(logLine(80), ",0,DF,", ",8,DF,", 1), strings.Replace(logLine(80), ",S,", ",SA,", 1), logLine(65536), logLine(0), strings.Replace(logLine(80), "203.0.113.9", "example.org", 1), strings.Repeat("x", 4097)} {
		if _, err := ParseCSV(bad); err == nil {
			t.Fatal("untrusted or irrelevant metadata accepted")
		}
	}
	r, _ := ParseCSV(logLine(80))
	if s, e := w.Add(r, now.Add(2*time.Minute)); e != nil || s != nil {
		t.Fatal("expired samples retained", s, e)
	}
	if _, err := w.Add(r, now); err == nil {
		t.Fatal("clock regression accepted")
	}
}
