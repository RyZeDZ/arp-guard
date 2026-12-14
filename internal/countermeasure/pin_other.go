//go:build !linux && !windows

package countermeasure

import (
	"errors"
	"net"
	"net/netip"
)

func pin(net.Interface, netip.Addr, net.HardwareAddr) error {
	return errors.New("static entries are not supported on this system")
}

func unpin(net.Interface, netip.Addr) error {
	return errors.New("static entries are not supported on this system")
}
