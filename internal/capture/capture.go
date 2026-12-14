package capture

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/RyZeDZ/arp-guard/internal/arp"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"
)

func Live(ctx context.Context, iface string) (<-chan arp.Event, error) {
	handle, err := pcap.OpenLive(iface, 1600, false, 500*time.Millisecond)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", iface, err)
	}
	return start(ctx, handle)
}

func File(ctx context.Context, path string) (<-chan arp.Event, error) {
	handle, err := pcap.OpenOffline(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	return start(ctx, handle)
}

func start(ctx context.Context, handle *pcap.Handle) (<-chan arp.Event, error) {
	if err := handle.SetBPFFilter("arp"); err != nil {
		handle.Close()
		return nil, fmt.Errorf("set filter: %w", err)
	}
	out := make(chan arp.Event, 64)
	packets := gopacket.NewPacketSource(handle, handle.LinkType()).Packets()
	go func() {
		defer close(out)
		defer handle.Close()
		for {
			select {
			case <-ctx.Done():
				return
			case pkt, ok := <-packets:
				if !ok {
					return
				}
				ev, ok := decode(pkt)
				if !ok {
					continue
				}
				select {
				case out <- ev:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out, nil
}

func decode(pkt gopacket.Packet) (arp.Event, bool) {
	a, ok := pkt.Layer(layers.LayerTypeARP).(*layers.ARP)
	if !ok {
		return arp.Event{}, false
	}
	senderIP, ok := netip.AddrFromSlice(a.SourceProtAddress)
	if !ok {
		return arp.Event{}, false
	}
	targetIP, ok := netip.AddrFromSlice(a.DstProtAddress)
	if !ok {
		return arp.Event{}, false
	}
	return arp.Event{
		Time:      pkt.Metadata().Timestamp,
		Op:        arp.Op(a.Operation),
		SenderMAC: a.SourceHwAddress,
		SenderIP:  senderIP,
		TargetMAC: a.DstHwAddress,
		TargetIP:  targetIP,
	}, true
}
