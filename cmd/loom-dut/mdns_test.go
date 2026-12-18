package main

import (
	"net"
	"slices"
	"testing"

	"github.com/Domktorymysli/vclu-loom/mdns"
)

// -mdns-iface names the interfaces the responder uses; the network built from it lists
// only those (here the loopback, which the default selection leaves out).
func TestMDNSIface(t *testing.T) {
	if c := mdnsConfig(" eth0, en1,,", true); !slices.Equal(c.Interfaces, []string{"eth0", "en1"}) || !c.IPv4 {
		t.Fatalf("%+v", c)
	}
	if c := mdnsConfig("", false); len(c.Interfaces) != 0 {
		t.Fatalf("default: %+v", c)
	}
	all, err := net.Interfaces()
	if err != nil {
		t.Skip(err)
	}
	i := slices.IndexFunc(all, func(n net.Interface) bool { return n.Flags&net.FlagLoopback != 0 })
	if i < 0 {
		t.Skip("no loopback interface")
	}
	lo := all[i].Name
	ifaces, err := mdns.NewUDPNetwork(mdnsConfig(lo, false)).Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	if len(ifaces) != 1 || ifaces[0].Name != lo {
		t.Fatalf("interfaces %+v, want only %s", ifaces, lo)
	}
	def, _ := mdns.NewUDPNetwork(mdnsConfig("", false)).Interfaces()
	if slices.ContainsFunc(def, func(f mdns.Interface) bool { return f.Name == lo }) {
		t.Fatalf("default selection has the loopback: %+v", def)
	}
}
