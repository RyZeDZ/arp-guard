package countermeasure

import (
	"fmt"
	"net"
	"net/netip"
)

func Pin(ip netip.Addr, mac net.HardwareAddr) (string, error) {
	ifc, err := interfaceFor(ip)
	if err != nil {
		return "", err
	}
	if err := pin(ifc, ip, mac); err != nil {
		return "", err
	}
	return ifc.Name, nil
}

func Unpin(ip netip.Addr) (string, error) {
	ifc, err := interfaceFor(ip)
	if err != nil {
		return "", err
	}
	if err := unpin(ifc, ip); err != nil {
		return "", err
	}
	return ifc.Name, nil
}

func interfaceFor(ip netip.Addr) (net.Interface, error) {
	if !ip.Is4() {
		return net.Interface{}, fmt.Errorf("%s is not an IPv4 address", ip)
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return net.Interface{}, fmt.Errorf("list interfaces: %w", err)
	}
	for _, ifc := range ifaces {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			local, ok := netip.AddrFromSlice(ipnet.IP)
			if !ok {
				continue
			}
			local = local.Unmap()
			if local == ip {
				return net.Interface{}, fmt.Errorf("%s is this computer's own address", ip)
			}
			ones, _ := ipnet.Mask.Size()
			if netip.PrefixFrom(local, ones).Contains(ip) {
				return ifc, nil
			}
		}
	}
	return net.Interface{}, fmt.Errorf("no network interface here is on the same network as %s", ip)
}
