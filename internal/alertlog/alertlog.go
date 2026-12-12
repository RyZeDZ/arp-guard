package alertlog

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/RyZeDZ/arp-guard/internal/detect"
	"github.com/RyZeDZ/arp-guard/internal/wire"
)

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
	return l.enc.Encode(wire.FromAlert(a))
}

func (l *Logger) Close() error {
	return l.f.Close()
}
