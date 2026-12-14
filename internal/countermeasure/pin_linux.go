//go:build linux

package countermeasure

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"

	"github.com/vishvananda/netlink"
)

func pin(ifc net.Interface, ip netip.Addr, mac net.HardwareAddr) error {
	err := netlink.NeighSet(&netlink.Neigh{
		LinkIndex:    ifc.Index,
		Family:       netlink.FAMILY_V4,
		State:        netlink.NUD_PERMANENT,
		IP:           ip.AsSlice(),
		HardwareAddr: mac,
	})
	return explain("set static entry", ip, err)
}

func unpin(ifc net.Interface, ip netip.Addr) error {
	err := netlink.NeighDel(&netlink.Neigh{
		LinkIndex: ifc.Index,
		Family:    netlink.FAMILY_V4,
		IP:        ip.AsSlice(),
	})
	return explain("remove static entry", ip, err)
}

func explain(action string, ip netip.Addr, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, os.ErrPermission):
		return fmt.Errorf("%s: permission denied, grant the helper its rights with sudo setcap cap_net_raw,cap_net_admin+eip <path to arpguardd>", action)
	case errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("%s: there is no entry for %s", action, ip)
	default:
		return fmt.Errorf("%s: %w", action, err)
	}
}
