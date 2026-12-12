package detect

import (
	"net"
	"net/netip"
	"testing"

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
