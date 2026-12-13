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

const (
	quietTimeout   = 10 * time.Second
	replyGrace     = 5 * time.Second
	burstWindow    = 10 * time.Second
	burstThreshold = 4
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
	case "RECOVERED":
		return fmt.Sprintf("%s [%s] %s back to normal (no forged replies for %v)", a.Time.Format("15:04:05.000"), a.Sig, a.IP, quietTimeout)
	case "S3":
		return fmt.Sprintf("%s [%s] unsolicited reply: %s is-at %s (no request seen)", a.Time.Format("15:04:05.000"), a.Sig, a.IP, a.NewMAC)
	case "S4":
		return fmt.Sprintf("%s [%s] reply burst from %s (over %d replies in %v)", a.Time.Format("15:04:05.000"), a.Sig, a.NewMAC, burstThreshold, burstWindow)
	default:
		return fmt.Sprintf("Unknown signal %s", a.Sig)
	}
}

type Detector struct {
	known    map[netip.Addr]net.HardwareAddr
	ipsOf    map[string]map[netip.Addr]bool
	active   map[netip.Addr]*incident
	asked    map[netip.Addr]time.Time
	replies  map[string][]time.Time
	bursting map[string]bool
}

type incident struct {
	since    time.Time
	lastSeen time.Time
	fakeMAC  net.HardwareAddr
}

func New() *Detector {
	return &Detector{
		known:    make(map[netip.Addr]net.HardwareAddr),
		ipsOf:    make(map[string]map[netip.Addr]bool),
		active:   make(map[netip.Addr]*incident),
		asked:    make(map[netip.Addr]time.Time),
		replies:  make(map[string][]time.Time),
		bursting: make(map[string]bool),
	}
}

func (d *Detector) Handle(ev arp.Event) []Alert {
	if ev.SenderIP.IsUnspecified() {
		return nil
	}
	if ev.Op == arp.Request {
		d.asked[ev.TargetIP] = ev.Time
	}
	var alerts []Alert
	if a, ok := d.checkS1(ev); ok {
		alerts = append(alerts, a)
	}
	if a, ok := d.checkS2(ev); ok {
		alerts = append(alerts, a)
	}
	if a, ok := d.checkS3(ev); ok {
		alerts = append(alerts, a)
	}
	if a, ok := d.checkS4(ev); ok {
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
	inc, open := d.active[ev.SenderIP]
	if open {
		inc.lastSeen = ev.Time
		return Alert{}, false
	}
	d.active[ev.SenderIP] = &incident{since: ev.Time, lastSeen: ev.Time, fakeMAC: slices.Clone(ev.SenderMAC)}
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

func (d *Detector) checkS3(ev arp.Event) (Alert, bool) {
	if ev.Op != arp.Reply {
		return Alert{}, false
	}
	if ev.SenderIP == ev.TargetIP {
		return Alert{}, false
	}
	askedAt, ok := d.asked[ev.SenderIP]
	if ok && ev.Time.Sub(askedAt) <= replyGrace {
		return Alert{}, false
	}
	return Alert{Time: ev.Time, Sig: "S3", IP: ev.SenderIP, NewMAC: ev.SenderMAC}, true
}

func (d *Detector) checkS4(ev arp.Event) (Alert, bool) {
	if ev.Op != arp.Reply {
		return Alert{}, false
	}
	key := ev.SenderMAC.String()
	cutoff := ev.Time.Add(-burstWindow)
	kept := d.replies[key][:0]
	for _, t := range d.replies[key] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	kept = append(kept, ev.Time)
	d.replies[key] = kept

	if len(kept) > burstThreshold {
		if d.bursting[key] {
			return Alert{}, false
		}
		d.bursting[key] = true
		return Alert{Time: ev.Time, Sig: "S4", IP: ev.SenderIP, NewMAC: ev.SenderMAC}, true
	}
	d.bursting[key] = false
	return Alert{}, false
}

func (d *Detector) Tick(now time.Time) []Alert {
	var alerts []Alert
	for ip, inc := range d.active {
		if now.Sub(inc.lastSeen) > quietTimeout {
			delete(d.active, ip)
			alerts = append(alerts, Alert{Time: now, Sig: "RECOVERED", IP: ip, OldMAC: d.known[ip], NewMAC: inc.fakeMAC})
		}
	}
	return alerts
}
