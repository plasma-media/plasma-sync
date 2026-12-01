package discovery

import (
	"github.com/miekg/dns"
	"net"
	"strings"
	"testing"
)

func addresses(values ...string) []net.Addr {
	var out []net.Addr
	for _, v := range values {
		ip, n, _ := net.ParseCIDR(v)
		n.IP = ip
		out = append(out, n)
	}
	return out
}
func TestInterfaceIngressIsolation(t *testing.T) {
	flags := net.FlagUp | net.FlagMulticast
	private := net.Interface{Index: 1, Flags: flags}
	other := net.Interface{Index: 2, Flags: flags}
	public := net.Interface{Index: 3, Flags: flags}
	first := eligible(private, addresses("192.168.50.1/24", "fe80::1/64"), nil)
	second := eligible(other, addresses("10.0.0.1/24"), nil)
	blocked := eligible(public, addresses("203.0.113.1/24", "2001:db8::3/64"), nil)
	if len(blocked) != 0 {
		t.Fatal("public interface admitted via link-local", blocked)
	}
	r := responder{id: "nonsecret-server-id", port: 8080, interfaces: map[int][]string{1: first, 2: second, 3: blocked}}
	query := new(dns.Msg)
	query.SetQuestion(service, dns.TypePTR)
	packet, _ := query.Pack()
	// These packets model both wildcard unicast and multicast ingress. The gate
	// runs before every write, regardless of destination address or QU.
	for _, index := range []int{0, 3, 99} {
		for _, src := range []string{"192.168.50.2", "203.0.113.2", "fe80::2"} {
			if b := r.reply(index, net.ParseIP(src), packet); len(b) != 0 {
				t.Fatal("public/unknown ingress leaked", index, string(b))
			}
		}
	}
	if b := r.reply(1, net.ParseIP("8.8.8.8"), packet); len(b) != 0 {
		t.Fatal("public source answered")
	}
	for index, expected := range map[int]string{1: "192.168.50.1", 2: "10.0.0.1"} {
		b := r.reply(index, net.ParseIP("192.168.50.2"), packet)
		var msg dns.Msg
		if len(b) == 0 || msg.Unpack(b) != nil {
			t.Fatal("missing response")
		}
		text := msg.String()
		if !strings.Contains(text, "serverId=nonsecret-server-id") || !strings.Contains(text, "protocol=1") || !strings.Contains(text, expected) {
			t.Fatal(text)
		}
		foreign := "10.0.0.1"
		if index == 2 {
			foreign = "192.168.50.1"
		}
		if strings.Contains(text, foreign) || strings.Contains(text, "203.0.113.1") {
			t.Fatal("foreign addresses leaked", text)
		}
	}
	loop := private
	loop.Flags |= net.FlagLoopback
	if len(eligible(loop, addresses("192.168.1.1/24"), nil)) != 0 {
		t.Fatal("loopback")
	}
	if len(eligible(private, addresses("192.168.50.1/24"), net.ParseIP("192.168.50.2"))) != 0 {
		t.Fatal("bind ignored")
	}
}

func TestDualStackLANAdvertisesOnlyPrivateAddresses(t *testing.T) {
	iface := net.Interface{Index: 7, Flags: net.FlagUp | net.FlagMulticast}
	ips := eligible(iface, addresses("192.168.50.1/24", "2001:db8:50::1/64", "203.0.113.1/24", "fe80::1/64"), nil)
	if len(ips) != 2 {
		t.Fatal("LAN disabled by public addresses", ips)
	}
	r := responder{id: "server", port: 8080, interfaces: map[int][]string{7: ips}}
	query := new(dns.Msg)
	query.SetQuestion(service, dns.TypePTR)
	packet, _ := query.Pack()
	wire := r.reply(7, net.ParseIP("192.168.50.2"), packet)
	var response dns.Msg
	if len(wire) == 0 || response.Unpack(wire) != nil {
		t.Fatal("dual-stack LAN did not answer")
	}
	text := response.String()
	if !strings.Contains(text, "192.168.50.1") || strings.Contains(text, "2001:db8") || strings.Contains(text, "203.0.113.1") {
		t.Fatal("missing private or leaked public address", text)
	}
	for _, values := range [][]string{{"2001:db8::1/64"}, {"203.0.113.1/24"}, {"169.254.1.2/16"}} {
		if len(eligible(iface, addresses(values...), nil)) != 0 {
			t.Fatal("public-only interface admitted")
		}
	}
	for _, v := range []string{"fd00::1/64", "fe80::1/64"} {
		if len(eligible(iface, addresses(v, "2001:db8::1/64"), nil)) != 1 {
			t.Fatal("private IPv6 interface disabled", v)
		}
	}
}
