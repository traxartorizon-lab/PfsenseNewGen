package behavior

import (
	"net/netip"
	"testing"
	"time"
)

func TestLANWindow(t *testing.T) {
	w := NewLANWatch(map[string]string{"hn0": "wan", "hn1": "lan"}, []string{"lan"}, []string{"192.0.2.130/30"}, []string{"192.0.2.130"})
	now := time.Now()
	r := Record{Interface: "hn1", Source: netip.MustParseAddr("192.0.2.129"), Protocol: "TCP", DestinationPort: 445, InitialSYN: true}
	for i := 1; i <= 8; i++ {
		r.Destination = netip.AddrFrom4([4]byte{198, 51, 100, byte(i)})
		for _, link := range []string{"hn0", "hn1"} {
			r.Interface = link
			for j := 0; j < 4; j++ {
				if err := w.Observe(r, now); err != nil {
					t.Fatal(err)
				}
			}
		}
		if i < 8 && len(w.alerts) != 0 {
			t.Fatal("early alert")
		}
	}
	a, _ := w.Report(now)
	if len(a.Alerts) != 1 || a.Alerts[0].Interface != "lan" || a.Alerts[0].IP != "192.0.2.129" {
		t.Fatal(a)
	}
	a, _ = w.Report(now.Add(16 * time.Minute))
	if len(a.Alerts) != 0 || len(w.windows) != 0 {
		t.Fatal("stale")
	}
}
