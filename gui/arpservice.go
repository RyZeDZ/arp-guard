package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/RyZeDZ/arp-guard/internal/wire"
	"github.com/gopacket/gopacket/pcap"
	"github.com/wailsapp/wails/v3/pkg/application"
)

type ArpService struct {
	app      *application.App
	mu       sync.Mutex
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	stopping bool
}

type Iface struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Addresses   []string `json:"addresses"`
}

type Status struct {
	State   string `json:"state"`
	Iface   string `json:"iface,omitempty"`
	Message string `json:"message,omitempty"`
	LogPath string `json:"logPath,omitempty"`
}

func (s *ArpService) Interfaces() ([]Iface, error) {
	devs, err := pcap.FindAllDevs()
	if err != nil {
		return nil, fmt.Errorf("find devices: %w", err)
	}
	var ifaces []Iface
	for _, dev := range devs {
		addresses := []string{}
		for _, addr := range dev.Addresses {
			if addr.IP.To4() != nil {
				addresses = append(addresses, addr.IP.String())
			}
		}
		ifaces = append(ifaces, Iface{
			Name:        dev.Name,
			Description: dev.Description,
			Addresses:   addresses,
		})
	}
	return ifaces, nil
}

func (s *ArpService) Platform() string {
	return runtime.GOOS
}

func (s *ArpService) Start(iface string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cmd != nil {
		return errors.New("already monitoring")
	}
	helper, err := findHelper()
	if err != nil {
		return err
	}
	logPath, err := alertLogPath()
	if err != nil {
		return err
	}
	cmd := exec.Command(helper, "-i", iface, "-json", "-log", logPath)
	hideConsole(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", helper, err)
	}

	s.cmd, s.stdin, s.stopping = cmd, stdin, false
	s.app.Event.Emit("arp:status", Status{State: "running", Iface: iface, LogPath: logPath})
	go s.read(stdout, cmd, &errBuf)
	return nil
}

func (s *ArpService) read(stdout io.Reader, cmd *exec.Cmd, errBuf *bytes.Buffer) {
	sc := bufio.NewScanner(stdout)
	for sc.Scan() {
		var msg wire.Msg
		if err := json.Unmarshal(sc.Bytes(), &msg); err != nil {
			continue
		}
		switch {
		case msg.Type == "event" && msg.Event != nil:
			s.app.Event.Emit("arp:event", msg.Event)
		case msg.Type == "alert" && msg.Alert != nil:
			s.app.Event.Emit("arp:alert", msg.Alert)
		}
	}
	err := cmd.Wait()

	s.mu.Lock()
	stopping := s.stopping
	s.cmd, s.stdin = nil, nil
	s.mu.Unlock()

	if err != nil && !stopping {
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		if strings.Contains(msg, "not permitted") || strings.Contains(msg, "ermission") {
			msg += " (grant capture right once: sudo setcap cap_net_raw,cap_net_admin+eip <path to arpguardd>)"
		}
		s.app.Event.Emit("arp:status", Status{State: "error", Message: msg})
		return
	}
	s.app.Event.Emit("arp:status", Status{State: "idle"})
}

func (s *ArpService) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cmd == nil {
		return nil
	}
	s.stopping = true
	s.stdin.Close()
	cmd := s.cmd
	time.AfterFunc(3*time.Second, func() { _ = cmd.Process.Kill() })
	return nil
}

func (s *ArpService) ServiceShutdown() error {
	return s.Stop()
}

func findHelper() (string, error) {
	name := "arpguardd"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if p := os.Getenv("ARPGUARDD"); p != "" {
		return p, nil
	}
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), name)
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("capture helper %s not found: place it next to ARP-Guard or set ARPGUARD", name)
}

func alertLogPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	dir = filepath.Join(dir, "arp-guard")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return filepath.Join(dir, "alerts.jsonl"), nil
}

func (s *ArpService) Pin(ip, mac string) error {
	return runHelper("-pin", ip, "-mac", mac)
}

func (s *ArpService) Unpin(ip string) error {
	return runHelper("-unpin", ip)
}

func runHelper(args ...string) error {
	helper, err := findHelper()
	if err != nil {
		return err
	}
	cmd := exec.Command(helper, args...)
	hideConsole(cmd)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	msg := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(out)), "arpguardd:"))
	if msg == "" {
		msg = err.Error()
	}
	return errors.New(msg)
}
