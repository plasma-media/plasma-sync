// Package discovery advertises only explicit private addresses, never tokens.
package discovery

import (
	"github.com/grandcat/zeroconf"
	"net"
)

func privateIP(ip net.IP) bool { return ip.IsPrivate() || ip.IsLinkLocalUnicast() }
func eligible(iface net.Interface, addrs []net.Addr, bind net.IP) []string {
	if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagMulticast == 0 || iface.Flags&net.FlagLoopback != 0 {
		return nil
	}
	var ips []string
	for _, addr := range addrs {
		ip, _, err := net.ParseCIDR(addr.String())
		if err != nil || !privateIP(ip) {
			continue
		}
		if bind != nil && !bind.IsUnspecified() && !bind.Equal(ip) {
			continue
		}
		ips = append(ips, ip.String())
	}
	return ips
}

type advertisement interface{ Shutdown() }
type registerFunc func(string, int, []string, []string, net.Interface) (advertisement, error)

func register(id string, port int, txt, ips []string, iface net.Interface) (advertisement, error) {
	return zeroconf.RegisterProxy("Plasma Sync "+id, "_plasma-sync._tcp", "local.", port, "plasma-sync-"+id+".local.", ips, txt, []net.Interface{iface})
}
func announce(id string, addr *net.TCPAddr, ifaces []net.Interface, addresses func(net.Interface) ([]net.Addr, error), reg registerFunc) (func(), error) {
	var ads []advertisement
	stop := func() {
		for _, ad := range ads {
			ad.Shutdown()
		}
	}
	for _, iface := range ifaces {
		addrs, err := addresses(iface)
		if err != nil {
			stop()
			return nil, err
		}
		ips := eligible(iface, addrs, addr.IP)
		if len(ips) == 0 {
			continue
		}
		ad, err := reg(id, addr.Port, []string{"protocol=1", "serverId=" + id}, ips, iface)
		if err != nil {
			stop()
			return nil, err
		}
		ads = append(ads, ad)
	}
	return stop, nil
}
func Start(id string, addr *net.TCPAddr) (func(), error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	return announce(id, addr, ifaces, func(i net.Interface) ([]net.Addr, error) { return i.Addrs() }, register)
}
