package capture

import (
	"context"
	"testing"

	"github.com/RyZeDZ/arp-guard/internal/detect"
)

func TestFileDryRun(t *testing.T) {
	events, err := File(context.Background(), "../../testdata/dryrun_fake_ip.pcap")
	if err != nil {
		t.Skipf("dry-run capture not available: %v", err)
	}
	d := detect.New()
	seen := map[string]int{}
	n := 0
	for ev := range events {
		n++
		for _, a := range d.Tick(ev.Time) {
			seen[a.Sig]++
		}
		for _, a := range d.Handle(ev) {
			seen[a.Sig]++
		}
	}
	if n == 0 {
		t.Fatal("no ARP packets decoded from the capture")
	}
	if seen["S2"] == 0 {
		t.Errorf("expected an S2 alert from the dry-run attack, got %v", seen)
	}
}
