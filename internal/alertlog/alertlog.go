package alertlog

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/RyZeDZ/arp-guard/internal/detect"
)

type record struct {
	Time     time.Time    `json:"time"`
	Sig      string       `json:"sig"`
	IP       netip.Addr   `json:"ip"`
	MAC      string       `json:"mac"`
	OldMAC   string       `json:"old_mac,omitempty"`
	OtherIPs []netip.Addr `json:"other_ips,omitempty"`
	Message  string       `json:"message"`
}

type Logger struct {
	f   *os.File
	enc *json.Encoder
}

func Open(path string) (*Logger, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, fmt.Errorf("open alert log: %w", err)
	}
	return &Logger{f: f, enc: json.NewEncoder(f)}, nil
}

func (l *Logger) Write(a detect.Alert) error {
	rec := record{
		Time: a.Time,
		Sig:  a.Sig,
		IP:   a.IP, MAC: a.NewMAC.String(),
		OldMAC:   a.OldMAC.String(),
		OtherIPs: a.OtherIPs,
		Message:  a.String(),
	}
	return l.enc.Encode(rec)
}

func (l *Logger) Close() error {
	return l.f.Close()
}
