package wire

import (
	"net/netip"
	"time"

	"github.com/RyZeDZ/arp-guard/internal/arp"
	"github.com/RyZeDZ/arp-guard/internal/detect"
)

type Alert struct {
	Time     time.Time    `json:"time"`
	Sig      string       `json:"sig"`
	IP       netip.Addr   `json:"ip"`
	MAC      string       `json:"mac"`
	OldMAC   string       `json:"old_mac,omitempty"`
	OtherIPs []netip.Addr `json:"other_ips,omitempty"`
	Message  string       `json:"message"`
}

type Event struct {
	Time      time.Time  `json:"time"`
	Op        string     `json:"op"`
	SenderIP  netip.Addr `json:"sender_ip"`
	SenderMAC string     `json:"sender_mac"`
	TargetIP  netip.Addr `json:"target_ip"`
	TargetMAC string     `json:"target_mac"`
}

type Msg struct {
	Type  string `json:"type"`
	Event *Event `json:"event,omitempty"`
	Alert *Alert `json:"alert,omitempty"`
}

func FromEvent(ev arp.Event) Event {
	event := Event{
		Time:      ev.Time,
		Op:        ev.Op.String(),
		SenderIP:  ev.SenderIP,
		SenderMAC: ev.SenderMAC.String(),
		TargetIP:  ev.TargetIP,
		TargetMAC: ev.TargetMAC.String(),
	}
	return event
}

func FromAlert(a detect.Alert) Alert {
	alert := Alert{
		Time:     a.Time,
		Sig:      a.Sig,
		IP:       a.IP,
		MAC:      a.NewMAC.String(),
		OldMAC:   a.OldMAC.String(),
		OtherIPs: a.OtherIPs,
		Message:  a.String(),
	}
	return alert
}
