// Package discovery implements interface-scoped DNS-SD without a wildcard
// responder that can disclose private records on unrelated interfaces.
package discovery

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"syscall"

	"github.com/miekg/dns"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

func privateIP(ip net.IP) bool { return ip.IsPrivate() || ip.IsLinkLocalUnicast() }
func eligible(iface net.Interface, addrs []net.Addr, bind net.IP) []string {
	if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagMulticast == 0 || iface.Flags&net.FlagLoopback != 0 {
		return nil
	}
	// A public interface's ubiquitous IPv6 link-local address is insufficient.
	for _, a := range addrs {
		ip, _, err := net.ParseCIDR(a.String())
		if err == nil && ip.IsGlobalUnicast() && !privateIP(ip) {
			return nil
		}
	}
	var ips []string
	for _, a := range addrs {
		ip, _, err := net.ParseCIDR(a.String())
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

type responder struct {
	id         string
	port       int
	interfaces map[int][]string
}

const service = "_plasma-sync._tcp.local."

func (r *responder) records(index int) []dns.RR {
	ips := r.interfaces[index]
	if len(ips) == 0 {
		return nil
	}
	host := "plasma-sync-" + r.id + ".local."
	instance := "Plasma Sync " + r.id + "." + service
	hdr := func(name string, t uint16) dns.RR_Header {
		return dns.RR_Header{Name: name, Rrtype: t, Class: dns.ClassINET, Ttl: 120}
	}
	out := []dns.RR{
		&dns.PTR{Hdr: hdr("_services._dns-sd._udp.local.", dns.TypePTR), Ptr: service},
		&dns.PTR{Hdr: hdr(service, dns.TypePTR), Ptr: instance},
		&dns.SRV{Hdr: hdr(instance, dns.TypeSRV), Port: uint16(r.port), Target: host},
		&dns.TXT{Hdr: hdr(instance, dns.TypeTXT), Txt: []string{"protocol=1", "serverId=" + r.id}},
	}
	for _, s := range ips {
		ip := net.ParseIP(s)
		if v4 := ip.To4(); v4 != nil {
			out = append(out, &dns.A{Hdr: hdr(host, dns.TypeA), A: v4})
		} else {
			out = append(out, &dns.AAAA{Hdr: hdr(host, dns.TypeAAAA), AAAA: ip})
		}
	}
	return out
}

// reply is the network ingress gate, shared by IPv4/IPv6 and exercised with
// fake interface metadata in tests. Unknown/public ingress gets no bytes.
func (r *responder) reply(index int, src net.IP, packet []byte) []byte {
	if len(r.interfaces[index]) == 0 || !privateIP(src) {
		return nil
	}
	var q dns.Msg
	if q.Unpack(packet) != nil || q.Response || q.Opcode != dns.OpcodeQuery {
		return nil
	}
	records := r.records(index)
	matched := false
	for _, question := range q.Question {
		for _, rr := range records {
			if strings.EqualFold(question.Name, rr.Header().Name) {
				matched = true
			}
		}
	}
	if !matched {
		return nil
	}
	var out dns.Msg
	out.SetReply(&q)
	out.Authoritative = true
	out.Answer = records
	wire, _ := out.Pack()
	return wire
}

type packetSocket struct {
	close func() error
	read  func([]byte) (int, int, net.Addr, error)
	write func([]byte, int, net.Addr) error
}

func openSocket(network string, ifaces []net.Interface) (packetSocket, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var result error
		err := c.Control(func(fd uintptr) { result = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1) })
		if err != nil {
			return err
		}
		return result
	}}
	addr := "0.0.0.0:5353"
	if network == "udp6" {
		addr = "[::]:5353"
	}
	raw, err := lc.ListenPacket(context.Background(), network, addr)
	if err != nil {
		return packetSocket{}, err
	}
	fail := func(err error) (packetSocket, error) { raw.Close(); return packetSocket{}, err }
	if network == "udp4" {
		c := ipv4.NewPacketConn(raw)
		if err = c.SetControlMessage(ipv4.FlagInterface, true); err != nil {
			return fail(err)
		}
		_ = c.SetMulticastTTL(255)
		for _, iface := range ifaces {
			if err = c.JoinGroup(&iface, &net.UDPAddr{IP: net.ParseIP("224.0.0.251")}); err != nil {
				return fail(err)
			}
		}
		return packetSocket{close: raw.Close, read: func(b []byte) (int, int, net.Addr, error) {
			n, cm, src, err := c.ReadFrom(b)
			index := 0
			if cm != nil {
				index = cm.IfIndex
			}
			return n, index, src, err
		}, write: func(b []byte, i int, dst net.Addr) error {
			_, err := c.WriteTo(b, &ipv4.ControlMessage{IfIndex: i}, dst)
			return err
		}}, nil
	}
	c := ipv6.NewPacketConn(raw)
	if err = c.SetControlMessage(ipv6.FlagInterface, true); err != nil {
		return fail(err)
	}
	_ = c.SetMulticastHopLimit(255)
	for _, iface := range ifaces {
		if err = c.JoinGroup(&iface, &net.UDPAddr{IP: net.ParseIP("ff02::fb")}); err != nil {
			return fail(err)
		}
	}
	return packetSocket{close: raw.Close, read: func(b []byte) (int, int, net.Addr, error) {
		n, cm, src, err := c.ReadFrom(b)
		index := 0
		if cm != nil {
			index = cm.IfIndex
		}
		return n, index, src, err
	}, write: func(b []byte, i int, dst net.Addr) error {
		_, err := c.WriteTo(b, &ipv6.ControlMessage{IfIndex: i}, dst)
		return err
	}}, nil
}
func Start(id string, addr *net.TCPAddr) (func(), error) {
	all, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	r := &responder{id: id, port: addr.Port, interfaces: map[int][]string{}}
	var ifaces []net.Interface
	for _, iface := range all {
		addrs, err := iface.Addrs()
		if err != nil {
			return nil, err
		}
		ips := eligible(iface, addrs, addr.IP)
		if len(ips) > 0 {
			r.interfaces[iface.Index] = ips
			ifaces = append(ifaces, iface)
		}
	}
	if len(ifaces) == 0 {
		return func() {}, nil
	}
	var sockets []packetSocket
	var wg sync.WaitGroup
	for _, family := range []string{"udp4", "udp6"} {
		socket, err := openSocket(family, ifaces)
		if err != nil {
			continue
		}
		sockets = append(sockets, socket)
		multicast := &net.UDPAddr{IP: net.ParseIP("224.0.0.251"), Port: 5353}
		if family == "udp6" {
			multicast.IP = net.ParseIP("ff02::fb")
		}
		for _, iface := range ifaces {
			announcement := dns.Msg{MsgHdr: dns.MsgHdr{Response: true, Authoritative: true}, Answer: r.records(iface.Index)}
			b, _ := announcement.Pack()
			_ = socket.write(b, iface.Index, multicast)
		}
		wg.Add(1)
		go func(s packetSocket, multicast *net.UDPAddr) {
			defer wg.Done()
			buf := make([]byte, 9000)
			for {
				n, index, src, err := s.read(buf)
				if err != nil {
					return
				}
				udp, ok := src.(*net.UDPAddr)
				if !ok {
					continue
				}
				reply := r.reply(index, udp.IP, buf[:n])
				if len(reply) == 0 {
					continue
				}
				// Unicast replies preserve ingress index too. A legacy/unicast query must
				// never be answered with addresses from a different private interface.
				dst := net.Addr(multicast)
				var q dns.Msg
				_ = q.Unpack(buf[:n])
				if udp.Port != 5353 {
					dst = src
				}
				for _, v := range q.Question {
					if v.Qclass&0x8000 != 0 {
						dst = src
					}
				}
				_ = s.write(reply, index, dst)
			}
		}(socket, multicast)
	}
	if len(sockets) == 0 {
		return nil, fmt.Errorf("no mDNS sockets available")
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			for _, s := range sockets {
				_ = s.close()
			}
			wg.Wait()
		})
	}, nil
}
