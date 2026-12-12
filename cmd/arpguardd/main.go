package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/RyZeDZ/arp-guard/internal/alertlog"
	"github.com/RyZeDZ/arp-guard/internal/capture"
	"github.com/RyZeDZ/arp-guard/internal/detect"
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
	logPath := flag.String("log", "alerts.jsonl", "file to append alerts to")
	flag.Parse()
	if *iface == "" {
		return listDevices()
	}
	logger, err := alertlog.Open(*logPath)
	if err != nil {
		return err
	}
	defer logger.Close()
	events, err := capture.Live(ctx, *iface)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "listening on", *iface)
	detector := detect.New()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				fmt.Fprintln(os.Stderr, "Stopping...")
				return nil
			}
			fmt.Println(ev)
			for _, alert := range detector.Handle(ev) {
				report(logger, alert)
			}
		case now := <-ticker.C:
			for _, a := range detector.Tick(now) {
				report(logger, a)
			}
		}
	}
}

func report(logger *alertlog.Logger, a detect.Alert) {
	if a.Sig == "RECOVERED" {
		fmt.Println("✅", a)
	} else {
		fmt.Println("🚨 ALERT", a)
	}
	err := logger.Write(a)
	if err != nil {
		fmt.Fprintf(os.Stderr, "arpguardd: write alert log: %v\n", err)
	}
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
