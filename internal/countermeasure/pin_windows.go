//go:build windows

package countermeasure

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"syscall"
	"unicode/utf16"
)

const createNoWindow = 0x08000000

func pin(ifc net.Interface, ip netip.Addr, mac net.HardwareAddr) error {
	dashed := strings.ReplaceAll(mac.String(), ":", "-")
	script := fmt.Sprintf(`netsh interface ipv4 delete neighbors interface=%[1]d address=%[2]s store=active | Out-Null
netsh interface ipv4 add neighbors interface=%[1]d address=%[2]s neighbor=%[3]s store=active
exit $LASTEXITCODE`, ifc.Index, ip, dashed)
	if err := elevate(script); err != nil {
		return err
	}
	if !permanent(ifc, ip) {
		return fmt.Errorf("windows did not keep a static entry for %s", ip)
	}
	return nil
}

func unpin(ifc net.Interface, ip netip.Addr) error {
	script := fmt.Sprintf(`Get-NetNeighbor -InterfaceIndex %[1]d -IPAddress %[2]s -ErrorAction SilentlyContinue | Remove-NetNeighbor -Confirm:$false -ErrorAction SilentlyContinue
Get-NetNeighbor -InterfaceIndex %[1]d -IPAddress %[2]s -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetNeighbor -Confirm:$false -ErrorAction SilentlyContinue
exit 0`, ifc.Index, ip)
	if err := elevate(script); err != nil {
		return err
	}
	if permanent(ifc, ip) {
		return fmt.Errorf("the static entry for %s is still there", ip)
	}
	return nil
}

func permanent(ifc net.Interface, ip netip.Addr) bool {
	query := fmt.Sprintf("(Get-NetNeighbor -InterfaceIndex %d -IPAddress %s -ErrorAction SilentlyContinue).State", ifc.Index, ip)
	out, err := hidden("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", query).Output()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "Permanent")
}

func elevate(script string) error {
	launcher := fmt.Sprintf(
		"$p = Start-Process -FilePath powershell.exe -ArgumentList '-NoProfile','-NonInteractive','-EncodedCommand','%s' -Verb RunAs -WindowStyle Hidden -PassThru; $null = $p.Handle; $p.WaitForExit(); exit $p.ExitCode",
		encode(script))
	out, err := hidden("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", launcher).CombinedOutput()
	if err == nil {
		return nil
	}
	text := string(out)
	if strings.Contains(text, "canceled by the user") || strings.Contains(text, "cancelled by the user") {
		return errors.New("cancelled at the Windows administrator prompt")
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return fmt.Errorf("the elevated command failed with exit code %d", exit.ExitCode())
	}
	return fmt.Errorf("run powershell: %w", err)
}

func hidden(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	return cmd
}

func encode(script string) string {
	units := utf16.Encode([]rune(script))
	buf := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(buf[i*2:], u)
	}
	return base64.StdEncoding.EncodeToString(buf)
}