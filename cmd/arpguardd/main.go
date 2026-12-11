package main

import (
	"fmt"
	"os"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/pcap"
)

const iface = "wlp4s0"

func main() {
	handle, err := pcap.OpenLive(iface, 1600, false, pcap.BlockForever)
	if err != nil {
		fmt.Fprintf(os.Stderr, "arpguard: openlive: %v\n", err)
		os.Exit(1)
	}
	src := gopacket.NewPacketSource(handle, handle.LinkType())
	count := 0
	defer handle.Close()
	for pkt := range src.Packets() {
		count++
		ts := pkt.Metadata().Timestamp.Format("15:04:05.000")
		size := len(pkt.Data())
		fmt.Printf("#%d: %s (%d)\n", count, ts, size)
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