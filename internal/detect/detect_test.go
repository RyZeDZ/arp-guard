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
	if len(first) != 0 {
		t.Fatalf("first event: got %d alerts, want 0", len(first))
	}
	second := d.Handle(arp.Event{Op: arp.Reply, SenderIP: ip, SenderMAC: fakeMAC})
	if len(second) != 1 {
		t.Fatalf("second event: got %d alerts, want 1", len(second))
	}
	if second[0].Sig != "S1" {
		t.Errorf("got sig %q, want S1", second[0].Sig)
	}
}

func TestSameIPMACNoAlert(t *testing.T) {
	d := New()
	ip := netip.MustParseAddr("192.168.56.50")
	mac, _ := net.ParseMAC("08:00:27:aa:bb:cc")
	first := d.Handle(arp.Event{Op: arp.Reply, SenderIP: ip, SenderMAC: mac})
	if len(first) != 0 {
		t.Fatalf("first event: got %d alerts, want 0", len(first))
	}
	second := d.Handle(arp.Event{Op: arp.Reply, SenderIP: ip, SenderMAC: mac})
	if len(second) != 0 {
		t.Fatalf("second event: got %d alerts, want 0", len(second))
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

	first := d.Handle(arp.Event{Op: arp.Reply, SenderIP: ip, SenderMAC: realMAC})
	if len(first) != 0 {
		t.Fatalf("first event: got %d alerts, want 0", len(first))
	}
	second := d.Handle(arp.Event{Op: arp.Reply, SenderIP: ip, SenderMAC: fakeMAC})
	if len(second) != 1 {
		t.Fatalf("second event: got %d alerts, want 1", len(second))
	}
	third := d.Handle(arp.Event{Op: arp.Reply, SenderIP: ip, SenderMAC: fakeMAC})
	if len(third) != 0 {
		t.Fatalf("third event: got %d alerts, want 0", len(third))
	}
}

func TestRecovery(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	d := New()
	ip := netip.MustParseAddr("192.168.56.50")
	realMAC, _ := net.ParseMAC("08:00:27:aa:bb:cc")
	fakeMAC, _ := net.ParseMAC("08:00:27:c3:fb:76")
	first := d.Handle(arp.Event{Time: t0, Op: arp.Reply, SenderIP: ip, SenderMAC: realMAC})
	if len(first) != 0 {
		t.Fatalf("first event: got %d alerts, want 0", len(first))
	}
	second := d.Handle(arp.Event{Time: t0.Add(1 * time.Second), Op: arp.Reply, SenderIP: ip, SenderMAC: fakeMAC})
	if len(second) != 1 {
		t.Fatalf("second event: got %d alerts, want 1", len(second))
	}
	if got := d.Tick(t0.Add(5 * time.Second)); len(got) != 0 {
		t.Fatalf("tick at +5s: got %d alerts, want 0", len(got))
	}
	got := d.Tick(t0.Add(12 * time.Second))
	if len(got) != 1 || got[0].Sig != "RECOVERED" {
		t.Fatalf("tick at +12s: got %v, want one RECOVERED", got)
	}
	again := d.Handle(arp.Event{Time: t0.Add(20 * time.Second), Op: arp.Reply, SenderIP: ip, SenderMAC: fakeMAC})
	if len(again) != 1 || again[0].Sig != "S1" {
		t.Fatalf("after recovery: got %v, want one S1", again)
	}
}
