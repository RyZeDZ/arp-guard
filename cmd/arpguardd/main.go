package main

import (
	"fmt"
	"net"
	"os"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"
)

const iface = "wlp4s0"

func main() {
	handle, err := pcap.OpenLive(iface, 1600, false, pcap.BlockForever)
	if err != nil {
		fmt.Fprintf(os.Stderr, "arpguardd: openlive: %v\n", err)
		os.Exit(1)
	}
	defer handle.Close()
	if err := handle.SetBPFFilter("arp"); err != nil {
		fmt.Fprintf(os.Stderr, "arpguardd: BPFFilter: %v\n", err)
		os.Exit(1)
	}
	src := gopacket.NewPacketSource(handle, handle.LinkType())
	for pkt := range src.Packets() {
		a, ok := pkt.Layer(layers.LayerTypeARP).(*layers.ARP)
		if !ok {
			continue
		}
		ts := pkt.Metadata().Timestamp.Format("15:04:05.000")
		switch a.Operation {
		case layers.ARPRequest:
			fmt.Printf("%s: REQUEST who-has %s tell %s (%s)\n", ts, net.IP(a.DstProtAddress), net.IP(a.SourceProtAddress), net.HardwareAddr(a.SourceHwAddress))
		case layers.ARPReply:
			fmt.Printf("%s: IP %s is at MAC %s (to %s)\n", ts, net.IP(a.SourceProtAddress), net.HardwareAddr(a.SourceHwAddress), net.IP(a.DstProtAddress))
		default:
			fmt.Printf("Unknown operation code: %d\n", a.Operation)
		}
	}
}

func listDevices() {
	devs, err := pcap.FindAllDevs()
	if err != nil {
		fmt.Fprintf(os.Stderr, "arpguardd: listDevices: %v\n", err)
		os.Exit(1)
	}
	for _, dev := range devs {
		fmt.Println("Device name:", dev.Name)
		for _, addr := range dev.Addresses {
			fmt.Println("-", addr.IP)
		}
	}
}
