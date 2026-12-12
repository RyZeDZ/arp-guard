package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/RyZeDZ/arp-guard/internal/alertlog"
	"github.com/RyZeDZ/arp-guard/internal/arp"
	"github.com/RyZeDZ/arp-guard/internal/capture"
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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	iface := flag.String("i", "", "network interface to monitor")
	logPath := flag.String("log", "alerts.jsonl", "file to append alerts to")
	jsonOut := flag.Bool("json", false, "One JSON message per line on stdout")
	flag.Parse()
	if *iface == "" {
		return listDevices()
	}
	logger, err := alertlog.Open(*logPath)
	if err != nil {
		return err
	}
	defer logger.Close()
	if *jsonOut {
		go func() {
			io.Copy(io.Discard, os.Stdin)
			stop()
		}()
	}
	events, err := capture.Live(ctx, *iface)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "listening on", *iface)
	detector := detect.New()
	out := &output{json: *jsonOut, enc: json.NewEncoder(os.Stdout), logger: logger}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				fmt.Fprintln(os.Stderr, "Stopping...")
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

func (o *output) event(ev arp.Event) {
	if o.json {
		e := wire.FromEvent(ev)
		o.enc.Encode(wire.Msg{Type: "event", Event: &e})
		return
	}
	fmt.Println(ev)
}

func (o *output) alert(a detect.Alert) {
	err := o.logger.Write(a)
	if err != nil {
		fmt.Fprintf(os.Stderr, "arpguardd: write alert log: %v\n", err)
	}
	if o.json {
		alert := wire.FromAlert(a)
		o.enc.Encode(wire.Msg{Type: "alert", Alert: &alert})
		return
	}
	if a.Sig == "RECOVERED" {
		fmt.Println("✅", a)
	} else {
		fmt.Println("🚨 ALERT", a)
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
