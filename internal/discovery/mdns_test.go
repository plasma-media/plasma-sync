package discovery

import (
	"errors"
	"net"
	"reflect"
	"testing"
)

type fakeAd struct{ stopped bool }

func (a *fakeAd) Shutdown() { a.stopped = true }
func TestPrivateInterfacesAndTXT(t *testing.T) {
	iface := net.Interface{Index: 1, Flags: net.FlagUp | net.FlagMulticast}
	var addrs []net.Addr
	for _, v := range []string{"192.168.1.2/24", "10.0.0.2/8", "172.16.0.2/12", "169.254.2.3/16", "fc00::1/64", "fe80::1/64", "8.8.8.8/32", "2001:4860::1/64", "127.0.0.1/8", "::1/128"} {
		ip, n, _ := net.ParseCIDR(v)
		n.IP = ip
		addrs = append(addrs, n)
	}
	ips := eligible(iface, addrs, nil)
	if len(ips) != 6 {
		t.Fatal(ips)
	}
	for _, flags := range []net.Flags{net.FlagMulticast, net.FlagUp, net.FlagUp | net.FlagMulticast | net.FlagLoopback} {
		i := iface
		i.Flags = flags
		if len(eligible(i, addrs, nil)) != 0 {
			t.Fatal("ineligible interface")
		}
	}
	if got := eligible(iface, addrs, net.ParseIP("192.168.1.2")); !reflect.DeepEqual(got, []string{"192.168.1.2"}) {
		t.Fatal(got)
	}
	if len(eligible(iface, addrs, net.ParseIP("8.8.8.8"))) != 0 {
		t.Fatal("public bind announced")
	}
	ad := &fakeAd{}
	calls := 0
	reg := func(id string, port int, txt, ips []string, i net.Interface) (advertisement, error) {
		calls++
		if id != "server" || port != 8080 || !reflect.DeepEqual(txt, []string{"protocol=1", "serverId=server"}) || len(ips) != 6 || i.Index != 1 {
			t.Fatal(id, port, txt, ips, i)
		}
		return ad, nil
	}
	stop, err := announce("server", &net.TCPAddr{Port: 8080}, []net.Interface{iface}, func(net.Interface) ([]net.Addr, error) { return addrs, nil }, reg)
	if err != nil || calls != 1 {
		t.Fatal(err, calls)
	}
	stop()
	if !ad.stopped {
		t.Fatal("no shutdown")
	}
	calls = 0
	_, err = announce("server", &net.TCPAddr{Port: 8080}, []net.Interface{iface}, func(net.Interface) ([]net.Addr, error) { return nil, errors.New("failed") }, reg)
	if err == nil || calls != 0 {
		t.Fatal("address error ignored")
	}
}
