package detect

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/RyZeDZ/arp-guard/internal/arp"
)

type Alert struct {
	Time     time.Time
	Sig      string
	IP       netip.Addr
	OldMAC   net.HardwareAddr
	NewMAC   net.HardwareAddr
	OtherIPs []netip.Addr
}

func (a Alert) String() string {
	switch a.Sig {
	case "S1":
		return fmt.Sprintf("%s [%s] %s changed MAC %s -> %s", a.Time.Format("15:04:05.000"), a.Sig, a.IP, a.OldMAC, a.NewMAC)
	case "S2":
		return fmt.Sprintf("%s [%s] MAC %s now claims %s (already claimed %s)", a.Time.Format("15:04:05.000"), a.Sig, a.NewMAC, a.IP, a.OtherIPs)
	default:
		return fmt.Sprintf("Unknown signal %s", a.Sig)
	}
}

type Detector struct {
	known map[netip.Addr]net.HardwareAddr
	ipsOf map[string]map[netip.Addr]bool
}

func New() *Detector {
	return &Detector{
		known: make(map[netip.Addr]net.HardwareAddr),
		ipsOf: make(map[string]map[netip.Addr]bool),
	}
}

func (d *Detector) Handle(ev arp.Event) []Alert {
	if ev.SenderIP.IsUnspecified() {
		return nil
	}
	var alerts []Alert
	if a, ok := d.checkS1(ev); ok {
		alerts = append(alerts, a)
	}
	if a, ok := d.checkS2(ev); ok {
		alerts = append(alerts, a)
	}
	return alerts
}

func (d *Detector) checkS1(ev arp.Event) (Alert, bool) {
	old, seen := d.known[ev.SenderIP]
	if !seen {
		d.known[ev.SenderIP] = slices.Clone(ev.SenderMAC)
		return Alert{}, false
	}
	if bytes.Equal(old, ev.SenderMAC) {
		return Alert{}, false
	}
	return Alert{Time: ev.Time, Sig: "S1", IP: ev.SenderIP, OldMAC: old, NewMAC: ev.SenderMAC}, true
}

func (d *Detector) checkS2(ev arp.Event) (Alert, bool) {
	key := ev.SenderMAC.String()
	set, ok := d.ipsOf[key]
	if !ok {
		set = make(map[netip.Addr]bool)
		d.ipsOf[key] = set
	}
	if set[ev.SenderIP] {
		return Alert{}, false
	}
	set[ev.SenderIP] = true
	if len(set) < 2 {
		return Alert{}, false
	}
	var otherIPs []netip.Addr
	for ip := range set {
		if ip != ev.SenderIP {
			otherIPs = append(otherIPs, ip)
		}
	}
	slices.SortFunc(otherIPs, netip.Addr.Compare)
	return Alert{Time: ev.Time, Sig: "S2", IP: ev.SenderIP, NewMAC: ev.SenderMAC, OtherIPs: otherIPs}, true
}
