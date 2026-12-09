// SPDX-License-Identifier: AGPL-3.0-only
package behavior

import (
	"strings"
	"testing"
	"time"
)

func TestIPv6UDPAndNonIntrusiveTCPProbes(t *testing.T) {
	udp := "5,,,1000000103,igb0.10,match,block,in,6,0x00,0x0,64,udp,17,60,2001:db8::9,2001:db8::20,55555,53,12"
	if r, err := ParseCSV(udp); err != nil || r.Protocol != "UDP" || r.DestinationPort != 53 {
		t.Fatal(r, err)
	}
	for _, flags := range []string{"SEW", "F", "FPU", "", "A"} {
		if _, err := ParseCSV(strings.Replace(logLine(80), ",S,", ","+flags+",", 1)); err != nil {
			t.Fatal("probe ignored", flags, err)
		}
	}
	if _, err := ParseCSV("1,2,3,4,hn0,match,block,in,6"); err == nil {
		t.Fatal("truncated metadata accepted")
	}
}
func TestOnlyFreshSubThresholdBaselinesAreExposed(t *testing.T) {
	w := NewWindow()
	now := time.Now()
	r, _ := ParseCSV(logLine(80))
	w.Add(r, now)
	if metrics := w.Baselines(now); len(metrics) != 2 || metrics[0].Count != 1 {
		t.Fatal("normal observations unavailable", metrics)
	}
	for i := 1; i <= 5; i++ {
		r.DestinationPort = uint16(i)
		w.Add(r, now)
	}
	if len(w.Baselines(now)) != 0 || len(w.Baselines(now.Add(2*time.Minute))) != 0 {
		t.Fatal("suspicious or stale observations trained baseline")
	}
}
