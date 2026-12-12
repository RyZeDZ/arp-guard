package alertlog

import (
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/RyZeDZ/arp-guard/internal/detect"
	"github.com/RyZeDZ/arp-guard/internal/wire"
)

func TestWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("192.168.56.50")
	mac1, _ := net.ParseMAC("08:00:27:aa:bb:cc")
	mac2, _ := net.ParseMAC("08:00:27:01:02:03")
	alert := detect.Alert{Time: time.Now(), Sig: "S1", IP: ip, OldMAC: mac1, NewMAC: mac2}
	if err := l.Write(alert); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got wire.Alert
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.Sig != "S1" {
		t.Errorf("got Sig %q, expected S1", got.Sig)
	}
	if got.MAC != mac2.String() {
		t.Errorf("got MAC %q, expected %q", got.MAC, mac1.String())
	}
}
