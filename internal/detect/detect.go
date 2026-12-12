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
	Time   time.Time
	Sig    string
	IP     netip.Addr
	OldMAC net.HardwareAddr
	NewMAC net.HardwareAddr
}

func (a Alert) String() string {
	return fmt.Sprintf("%s [%s] %s changed MAC %s -> %s", a.Time.Format("15:04:05.000"), a.Sig, a.IP, a.OldMAC, a.NewMAC)
}

type Detector struct {
	known map[netip.Addr]net.HardwareAddr
}

func New() *Detector {
	return &Detector{known: make(map[netip.Addr]net.HardwareAddr)}
}

func (d *Detector) Handle(ev arp.Event) []Alert {
	if ev.SenderIP.IsUnspecified() {
		return nil
	}
	old, seen := d.known[ev.SenderIP]
	if !seen {
		d.known[ev.SenderIP] = slices.Clone(ev.SenderMAC)
		return nil
	}
	if bytes.Equal(old, ev.SenderMAC) {
		return nil
	}
	return []Alert{{Time: ev.Time, Sig: "S1", IP: ev.SenderIP, OldMAC: old, NewMAC: ev.SenderMAC}}
}
