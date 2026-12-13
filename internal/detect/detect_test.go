package detect

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/RyZeDZ/arp-guard/internal/arp"
)

func TestS1(t *testing.T) {
	d := New()
	ip := netip.MustParseAddr("192.168.56.50")
	realMAC, _ := net.ParseMAC("08:00:27:aa:bb:cc")
	fakeMAC, _ := net.ParseMAC("08:00:27:c3:fb:76")

	first := d.Handle(arp.Event{Op: arp.Reply, SenderIP: ip, SenderMAC: realMAC})
	if hasSig(first, "S1") {
		t.Fatalf("first event should not raise S1: %v", first)
	}
	second := d.Handle(arp.Event{Op: arp.Reply, SenderIP: ip, SenderMAC: fakeMAC})
	if !hasSig(second, "S1") {
		t.Fatalf("second event should raise S1: %v", second)
	}
}

func TestSameIPMACNoAlert(t *testing.T) {
	d := New()
	ip := netip.MustParseAddr("192.168.56.50")
	mac, _ := net.ParseMAC("08:00:27:aa:bb:cc")
	first := d.Handle(arp.Event{Op: arp.Reply, SenderIP: ip, SenderMAC: mac})
	if hasSig(first, "S1") {
		t.Fatalf("first event should not raise S1: %v", first)
	}
	second := d.Handle(arp.Event{Op: arp.Reply, SenderIP: ip, SenderMAC: mac})
	if hasSig(second, "S1") {
		t.Fatalf("same IP+MAC should not raise S1: %v", second)
	}
}

func TestS2(t *testing.T) {
	d := New()
	ip1 := netip.MustParseAddr("192.168.56.50")
	ip2 := netip.MustParseAddr("192.168.56.51")
	mac, _ := net.ParseMAC("08:00:27:aa:bb:cc")
	first := d.Handle(arp.Event{Op: arp.Request, SenderIP: ip1, SenderMAC: mac})
	if len(first) != 0 {
		t.Fatalf("first event: got %d alerts, want 0", len(first))
	}
	second := d.Handle(arp.Event{Op: arp.Request, SenderIP: ip2, SenderMAC: mac})
	if len(second) != 1 {
		t.Fatalf("second event: got %d alerts, want 1", len(second))
	}
}

func TestS1OncePerIncident(t *testing.T) {
	d := New()
	ip := netip.MustParseAddr("192.168.56.50")
	realMAC, _ := net.ParseMAC("08:00:27:aa:bb:cc")
	fakeMAC, _ := net.ParseMAC("08:00:27:c3:fb:76")

	d.Handle(arp.Event{Op: arp.Reply, SenderIP: ip, SenderMAC: realMAC})
	second := d.Handle(arp.Event{Op: arp.Reply, SenderIP: ip, SenderMAC: fakeMAC})
	if !hasSig(second, "S1") {
		t.Fatalf("second event should raise S1: %v", second)
	}
	third := d.Handle(arp.Event{Op: arp.Reply, SenderIP: ip, SenderMAC: fakeMAC})
	if hasSig(third, "S1") {
		t.Fatalf("repeat in same incident should not raise S1 again: %v", third)
	}
}

func TestRecovery(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	d := New()
	ip := netip.MustParseAddr("192.168.56.50")
	realMAC, _ := net.ParseMAC("08:00:27:aa:bb:cc")
	fakeMAC, _ := net.ParseMAC("08:00:27:c3:fb:76")

	d.Handle(arp.Event{Time: t0, Op: arp.Reply, SenderIP: ip, SenderMAC: realMAC})
	second := d.Handle(arp.Event{Time: t0.Add(1 * time.Second), Op: arp.Reply, SenderIP: ip, SenderMAC: fakeMAC})
	if !hasSig(second, "S1") {
		t.Fatalf("expected S1 on MAC change: %v", second)
	}
	if got := d.Tick(t0.Add(5 * time.Second)); len(got) != 0 {
		t.Fatalf("tick at +5s: got %d, want 0", len(got))
	}
	if got := d.Tick(t0.Add(12 * time.Second)); !hasSig(got, "RECOVERED") {
		t.Fatalf("tick at +12s: expected RECOVERED, got %v", got)
	}
	again := d.Handle(arp.Event{Time: t0.Add(20 * time.Second), Op: arp.Reply, SenderIP: ip, SenderMAC: fakeMAC})
	if !hasSig(again, "S1") {
		t.Fatalf("after recovery expected new S1: %v", again)
	}
}

func hasSig(alerts []Alert, sig string) bool {
	for _, a := range alerts {
		if a.Sig == sig {
			return true
		}
	}
	return false
}

func TestS3Unsolicited(t *testing.T) {
	d := New()
	gw := netip.MustParseAddr("192.168.56.1")
	victim := netip.MustParseAddr("192.168.56.50")
	mac, _ := net.ParseMAC("08:00:27:c3:fb:76")
	got := d.Handle(arp.Event{Op: arp.Reply, SenderIP: gw, SenderMAC: mac, TargetIP: victim})
	if !hasSig(got, "S3") {
		t.Fatalf("expected S3, got %v", got)
	}
}

func TestS3Solicited(t *testing.T) {
	d := New()
	gw := netip.MustParseAddr("192.168.56.1")
	victim := netip.MustParseAddr("192.168.56.50")
	mac, _ := net.ParseMAC("08:00:27:c3:fb:76")
	t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	d.Handle(arp.Event{Op: arp.Request, SenderIP: victim, SenderMAC: mac, TargetIP: gw, Time: t0})
	got := d.Handle(arp.Event{Op: arp.Reply, SenderIP: gw, SenderMAC: mac, TargetIP: victim, Time: t0.Add(time.Second)})
	if hasSig(got, "S3") {
		t.Fatalf("solicited reply should not be S3: %v", got)
	}
}

func TestS4Burst(t *testing.T) {
	d := New()
	ip := netip.MustParseAddr("192.168.56.1")
	mac, _ := net.ParseMAC("08:00:27:c3:fb:76")
	t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	fired := false
	for i := 0; i < 8; i++ {
		got := d.Handle(arp.Event{Op: arp.Reply, SenderIP: ip, SenderMAC: mac, TargetIP: ip, Time: t0.Add(time.Duration(i) * time.Second)})
		if hasSig(got, "S4") {
			fired = true
		}
	}
	if !fired {
		t.Fatalf("expected an S4 burst alert")
	}
}
