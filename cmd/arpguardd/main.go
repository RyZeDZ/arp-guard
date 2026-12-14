package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/RyZeDZ/arp-guard/internal/alertlog"
	"github.com/RyZeDZ/arp-guard/internal/arp"
	"github.com/RyZeDZ/arp-guard/internal/capture"
	"github.com/RyZeDZ/arp-guard/internal/countermeasure"
	"github.com/RyZeDZ/arp-guard/internal/detect"
	"github.com/RyZeDZ/arp-guard/internal/wire"
	"github.com/gopacket/gopacket/pcap"
)

type output struct {
	json   bool
	enc    *json.Encoder
	logger *alertlog.Logger
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "arpguardd: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	iface := flag.String("i", "", "network interface to monitor")
	pcapPath := flag.String("pcap", "", "analyze a saved capture file instead of a live interface")
	logPath := flag.String("log", "alerts.jsonl", "file to append alerts to")
	jsonOut := flag.Bool("json", false, "one JSON message per line on stdout")
	pinIP := flag.String("pin", "", "add a static ARP entry for this IP")
	pinMAC := flag.String("mac", "", "MAC address for -pin")
	unpinIP := flag.String("unpin", "", "remove the static ARP entry for this IP")
	flag.Parse()

	switch {
	case *pinIP != "":
		return pin(*pinIP, *pinMAC)
	case *unpinIP != "":
		return unpin(*unpinIP)
	case *iface != "" && *pcapPath != "":
		return errors.New("use either -i or -pcap, not both")
	case *iface == "" && *pcapPath == "":
		return listDevices()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger, err := alertlog.Open(*logPath)
	if err != nil {
		return err
	}
	defer logger.Close()
	out := &output{json: *jsonOut, enc: json.NewEncoder(os.Stdout), logger: logger}

	if *jsonOut {
		go func() {
			io.Copy(io.Discard, os.Stdin)
			stop()
		}()
	}

	if *pcapPath != "" {
		return replay(ctx, *pcapPath, out)
	}
	return monitor(ctx, *iface, out)
}

func monitor(ctx context.Context, iface string, out *output) error {
	events, err := capture.Live(ctx, iface)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "listening on", iface)
	detector := detect.New()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				fmt.Fprintln(os.Stderr, "stopped")
				return nil
			}
			out.event(ev)
			for _, a := range detector.Handle(ev) {
				out.alert(a)
			}
		case now := <-ticker.C:
			for _, a := range detector.Tick(now) {
				out.alert(a)
			}
		}
	}
}

func replay(ctx context.Context, path string, out *output) error {
	events, err := capture.File(ctx, path)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "analyzing", path)
	detector := detect.New()
	counts := map[string]int{}
	report := func(a detect.Alert) {
		out.alert(a)
		counts[a.Sig]++
	}
	packets := 0
	for ev := range events {
		packets++
		for _, a := range detector.Tick(ev.Time) {
			report(a)
		}
		out.event(ev)
		for _, a := range detector.Handle(ev) {
			report(a)
		}
	}
	fmt.Fprintf(os.Stderr, "analyzed %d ARP packets\n", packets)
	for _, sig := range []string{"S1", "S2", "S3", "S4", "RECOVERED"} {
		if counts[sig] > 0 {
			fmt.Fprintf(os.Stderr, "  %-9s %d\n", sig, counts[sig])
		}
	}
	return nil
}

func pin(ipText, macText string) error {
	ip, err := netip.ParseAddr(ipText)
	if err != nil {
		return fmt.Errorf("invalid IP address %q", ipText)
	}
	mac, err := net.ParseMAC(macText)
	if err != nil {
		return fmt.Errorf("invalid MAC address %q (pass it with -mac)", macText)
	}
	name, err := countermeasure.Pin(ip, mac)
	if err != nil {
		return err
	}
	fmt.Printf("pinned %s to %s on %s\n", ip, mac, name)
	return nil
}

func unpin(ipText string) error {
	ip, err := netip.ParseAddr(ipText)
	if err != nil {
		return fmt.Errorf("invalid IP address %q", ipText)
	}
	name, err := countermeasure.Unpin(ip)
	if err != nil {
		return err
	}
	fmt.Printf("removed the static entry for %s on %s\n", ip, name)
	return nil
}

func (o *output) event(ev arp.Event) {
	if o.json {
		e := wire.FromEvent(ev)
		o.enc.Encode(wire.Msg{Type: "event", Event: &e})
		return
	}
	fmt.Println(ev)
}

func (o *output) alert(a detect.Alert) {
	if err := o.logger.Write(a); err != nil {
		fmt.Fprintf(os.Stderr, "arpguardd: write alert log: %v\n", err)
	}
	if o.json {
		w := wire.FromAlert(a)
		o.enc.Encode(wire.Msg{Type: "alert", Alert: &w})
		return
	}
	if a.Sig == "RECOVERED" {
		fmt.Println("✅", a)
		return
	}
	fmt.Println("🚨 ALERT", a)
}

func listDevices() error {
	devs, err := pcap.FindAllDevs()
	if err != nil {
		return fmt.Errorf("find devices: %w", err)
	}
	for _, dev := range devs {
		fmt.Println("Device name:", dev.Name)
		for _, addr := range dev.Addresses {
			fmt.Println("-", addr.IP)
		}
	}
	return nil
}
