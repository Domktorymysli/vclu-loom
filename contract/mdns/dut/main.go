// Command dut advertises a commissionable (and optionally an operational) Matter
// service with the mdns package over real multicast, or browses a service, for
// the manual interop checks in contract/mdns/README.md.
package main

import (
	"crypto/rand"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/mdns"
)

func main() {
	disc := flag.Uint("discriminator", 840, "long discriminator")
	port := flag.Uint("port", 5540, "port in the SRV record")
	cm := flag.Uint("cm", 1, "commissioning mode (CM)")
	vendor := flag.Uint("vendor", 0xFFF1, "vendor ID (VP)")
	product := flag.Uint("product", 0x8000, "product ID (VP)")
	instance := flag.String("instance", "", "commissionable instance name (default random)")
	host := flag.String("host", "", "host label (default random)")
	ifaces := flag.String("iface", "", "comma-separated interfaces (default all)")
	ipv4 := flag.Bool("ipv4", false, "also use IPv4")
	op := flag.String("operational", "", "also advertise <cfid hex>-<node hex>")
	browse := flag.String("browse", "", "browse this name instead of advertising, e.g. _matterc._udp.local")
	lookup := flag.String("lookup", "", "resolve one instance by SRV/TXT queries")
	dur := flag.Duration("for", 0, "stop after this long (default until interrupted)")
	flag.Parse()

	cfg := mdns.UDPConfig{IPv4: *ipv4}
	if *ifaces != "" {
		cfg.Interfaces = strings.Split(*ifaces, ",")
	}
	nw := mdns.NewUDPNetwork(cfg)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	if *dur > 0 {
		go func() { time.Sleep(*dur); stop <- os.Interrupt }()
	}
	if *browse != "" || *lookup != "" {
		runBrowser(nw, *browse, *lookup, stop)
		return
	}

	r, err := mdns.NewResponder(mdns.ResponderConfig{
		Network: nw, HostName: *host,
		OnConflict: func(old, renamed string) { fmt.Printf("conflict: %s -> %q\n", old, renamed) },
	})
	check(err)
	svc, err := mdns.CommissionableService(mdns.CommissionableParams{
		Instance: *instance,
		Port:     uint16(*port),
		TXT: mdns.CommissionableTXT{
			LongDiscriminator: uint16(*disc),
			VendorID:          dm.Some(uint16(*vendor)),
			ProductID:         dm.Some(uint16(*product)),
			CommissioningMode: uint8(*cm),
			CommonTXT: mdns.CommonTXT{
				SessionIdleInterval:   dm.Some(500 * time.Millisecond),
				SessionActiveInterval: dm.Some(300 * time.Millisecond),
			},
		},
	}, rand.Reader)
	check(err)
	reg, err := r.Add(svc)
	check(err)
	if *op != "" {
		f, n, err := mdns.ParseOperationalInstanceName(*op)
		check(err)
		_, err = r.Add(mdns.OperationalService(f, n, uint16(*port), mdns.CommonTXT{}))
		check(err)
	}
	ifs, _ := nw.Interfaces()
	fmt.Printf("host %s.local, instance %s._matterc._udp.local, subtypes %v, TXT %q\n", r.HostName(), reg.Instance(), svc.Subtypes, svc.TXT)
	for _, i := range ifs {
		fmt.Printf("  on %s: %v\n", i.Name, i.Addrs)
	}
	<-stop
	check(r.Close())
	fmt.Println("goodbye sent")
}

func runBrowser(nw mdns.Network, browse, lookup string, stop chan os.Signal) {
	b, err := mdns.NewBrowser(mdns.BrowserConfig{Network: nw})
	check(err)
	if browse != "" {
		defer b.Browse(mdns.ParseName(browse))()
	}
	if lookup != "" {
		defer b.Lookup(mdns.ParseName(lookup))()
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	seen := map[string]bool{}
	for {
		select {
		case <-stop:
			check(b.Close())
			return
		case <-tick.C:
		}
		var found []mdns.ServiceInstance
		if browse != "" {
			found = b.Instances(mdns.ParseName(browse))
		}
		if lookup != "" {
			if s, ok := b.Resolve(mdns.ParseName(lookup)); ok {
				found = append(found, s)
			}
		}
		for _, s := range found {
			line := fmt.Sprintf("%s -> %s:%d %v TXT %q", s.Name, s.Host, s.Port, s.Addrs, s.TXT)
			if !seen[line] {
				seen[line] = true
				fmt.Println(line)
			}
		}
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
