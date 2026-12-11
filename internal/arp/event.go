package arp

import (
	"fmt"
	"net"
	"net/netip"
	"time"
)

type Op uint16

const (
	Request Op = 1
	Reply   Op = 2
)

type Event struct {
	Time      time.Time
	Op        Op
	SenderMAC net.HardwareAddr
	SenderIP  netip.Addr
	TargetMAC net.HardwareAddr
	TargetIP  netip.Addr
}

func (o Op) String() string {
	switch o {
	case Request:
		return "REQUEST"
	case Reply:
		return "REPLY"
	default:
		return fmt.Sprintf("OP(%d)", uint16(o))
	}
}

func (e Event) String() string {
	ts := e.Time.Format("15:04:05.000")
	switch e.Op {
	case Request:
		return fmt.Sprintf("%s: REQUEST who-has %s tell %s (%s)", ts, e.TargetIP, e.SenderIP, e.SenderMAC)
	case Reply:
		return fmt.Sprintf("%s: REPLY %s is-at MAC %s (to %s)", ts, e.SenderIP, e.SenderMAC, e.TargetIP)
	default:
		return fmt.Sprintf("%s: Unknown operation code: %s", ts, e.Op)
	}
}
