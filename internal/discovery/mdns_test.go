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
	blocked := eligible(public, addresses("203.0.113.1/24", "fe80::3/64"), nil)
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
