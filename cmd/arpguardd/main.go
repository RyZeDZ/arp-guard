package main

import (
	"context"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/RyZeDZ/arp-guard/internal/arp"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "arpguardd: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	iface := flag.String("i", "", "network interface to monitor")
	flag.Parse()
	if *iface == "" {
		return listDevices()
	}
	handle, err := pcap.OpenLive(*iface, 1600, false, 500*time.Millisecond)
	if err != nil {
		return fmt.Errorf("open %s: %w", *iface, err)
	}
	defer func() {
		handle.Close()
		fmt.Fprintln(os.Stderr, "capture closed")
	}()
	if err := handle.SetBPFFilter("arp"); err != nil {
		return fmt.Errorf("set filter: %w", err)
	}
	fmt.Fprintln(os.Stderr, "Listening on", *iface)
	src := gopacket.NewPacketSource(handle, handle.LinkType())
	packets := src.Packets()
	for {
		select {
		case <-ctx.Done():
			fmt.Fprintln(os.Stderr, "Stopping...")
			return nil
		case pkt, ok := <-packets:
			if !ok {
				return nil
			}
			if ev, ok := toEvent(pkt); ok {
				fmt.Println(ev)
			}
		}
	}
}

func toEvent(pkt gopacket.Packet) (arp.Event, bool) {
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

func listDevices() error {
	devs, err := pcap.FindAllDevs()
	if err != nil {
		return fmt.Errorf("find devices: %w", err)
	}
	for _, dev := range devs {
		fmt.Fprintln(os.Stdout, "Device name:", dev.Name)
		for _, addr := range dev.Addresses {
			fmt.Fprintln(os.Stdout, "-", addr.IP)
		}
	}
	return nil
}
