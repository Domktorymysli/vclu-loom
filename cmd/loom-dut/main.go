// Command loom-dut is a test device for interop checks (contract/m1): a node with
// the CHIP development attestation credentials (VID 0xFFF1, PID 0x8000) on UDP,
// commissionable by IP with the test passcode; -light adds a Dimmable Light and
// SIGUSR1 then reports it toggled at the wall; -delay and -fail-* make its callbacks
// slow or failing (deferred command responses). -bridge adds an Aggregator with one
// bridged device of each kind (bridge.go; -delay and -fail-onoff apply to its plugs and
// lights); SIGUSR1 toggles plug-1 at the wall, SIGUSR2 adds or removes the "extra" plug,
// and -app-pipe takes JSON commands (the python certification tests' --app-pipe). Not for
// production: the credentials are public.
package main

import (
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Domktorymysli/vclu-loom/behaviors/root"
	"github.com/Domktorymysli/vclu-loom/clock"
	gd "github.com/Domktorymysli/vclu-loom/clusters/generaldiagnostics"
	"github.com/Domktorymysli/vclu-loom/devcreds"
	"github.com/Domktorymysli/vclu-loom/devices"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/mdns"
	"github.com/Domktorymysli/vclu-loom/node"
	"github.com/Domktorymysli/vclu-loom/onboarding"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/transport"
)

func main() {
	listen := flag.String("listen", "[::]:5540", "UDP address")
	dir := flag.String("store", "", "state directory (default: a new temporary one)")
	passcode := flag.Uint("passcode", 20202021, "setup passcode")
	discriminator := flag.Uint("discriminator", 3840, "discriminator (12 bits)")
	iface := flag.String("interface", "eth0", "network interface name for Network Commissioning")
	noMDNS := flag.Bool("no-mdns", false, "do not advertise (commissioning by address only)")
	mdnsIPv4 := flag.Bool("mdns-ipv4", false, "also advertise IPv4 addresses")
	mdnsIface := flag.String("mdns-iface", "", "advertise only on these interfaces (comma-separated; default: every usable one)")
	var lo lightOpts
	flag.BoolVar(&lo.on, "light", false, "add a Dimmable Light on endpoint 1 and print its state changes")
	flag.DurationVar(&lo.delay, "delay", 0, "light: each SetOn/SetLevel callback takes this long")
	flag.BoolVar(&lo.failOnOff, "fail-onoff", false, "light: SetOn callbacks fail")
	flag.BoolVar(&lo.failLevel, "fail-level", false, "light: SetLevel callbacks fail")
	bridged := flag.Bool("bridge", false, "add an Aggregator on endpoint 1 and bridged devices from endpoint 2")
	pipe := flag.String("app-pipe", "", "with -bridge: a named pipe to create and read JSON commands from")
	flag.Parse()
	if lo.on && *bridged {
		fmt.Fprintln(os.Stderr, "loom-dut: -light and -bridge both want endpoint 1")
		os.Exit(2)
	}
	if err := run(*listen, *dir, uint32(*passcode), uint16(*discriminator), *iface, !*noMDNS, mdnsConfig(*mdnsIface, *mdnsIPv4), lo, *bridged, *pipe); err != nil {
		fmt.Fprintln(os.Stderr, "loom-dut:", err)
		os.Exit(1)
	}
}

// lightOpts: the Dimmable Light and how its callbacks behave.
type lightOpts struct {
	on                   bool
	delay                time.Duration
	failOnOff, failLevel bool
}

// output plays the lamp driver: it waits and fails as asked.
func (o lightOpts) output(logf func(string, ...any), what string, v any, fail bool) error {
	time.Sleep(o.delay)
	if fail {
		logf("light: %s=%v failed", what, v)
		return fmt.Errorf("%s=%v: simulated failure", what, v)
	}
	logf("light: %s=%v", what, v)
	return nil
}

// mdnsConfig is the mDNS network of -mdns-iface and -mdns-ipv4: with interfaces named, the
// responder joins and answers only on them, so a controller never learns an address of a
// container link that may vanish (the cert runs share a Docker VM with other containers).
func mdnsConfig(ifaces string, ipv4 bool) mdns.UDPConfig {
	c := mdns.UDPConfig{IPv4: ipv4}
	for _, name := range strings.Split(ifaces, ",") {
		if name = strings.TrimSpace(name); name != "" {
			c.Interfaces = append(c.Interfaces, name)
		}
	}
	return c
}

func run(listen, dir string, passcode uint32, discriminator uint16, iface string, advertise bool, mc mdns.UDPConfig, lo lightOpts, bridged bool, pipe string) error {
	addr, err := netip.ParseAddrPort(listen)
	if err != nil {
		return err
	}
	if dir == "" {
		if dir, err = os.MkdirTemp("", "loom-dut-"); err != nil {
			return err
		}
	}
	store, err := storage.Dir(dir)
	if err != nil {
		return err
	}
	p := onboarding.Payload{VendorID: devcreds.VendorID, ProductID: devcreds.ProductID, Capabilities: onboarding.CapOnNetwork,
		HasCapabilities: true, Discriminator: onboarding.LongDiscriminator(discriminator), Passcode: passcode}
	qr, err := p.QRCode()
	if err != nil {
		return err
	}
	manual, err := p.ManualCode()
	if err != nil {
		return err
	}
	// DUT only: the codes carry the passcode. The library never prints or logs it.
	fmt.Printf("QR code:     %s\nManual code: %s\nState:       %s\n", qr, manual, dir)

	// One loop owns the node (architecture, design decision 1).
	loop := make(chan func(), 256)
	post := func(f func()) { loop <- f }
	logf := func(format string, args ...any) { fmt.Printf(time.Now().Format("15:04:05.000 ")+format+"\n", args...) }
	var adv node.Advertiser = node.NopAdvertiser{}
	if advertise {
		r, err := mdns.NewResponder(mdns.ResponderConfig{Network: mdns.NewUDPNetwork(mc),
			OnConflict: func(old, renamed string) { logf("mDNS name conflict: %s renamed %q", old, renamed) }})
		if err != nil {
			return err
		}
		defer func() { _ = r.Close() }()
		stop := r.WatchInterfaces(10 * time.Second)
		defer stop()
		logf("mDNS host %s", r.HostName())
		adv = node.NewMDNS(r, addr.Port(), nil)
	}
	n, err := node.New(node.Config{Advertiser: adv, Store: store, Clock: clock.Real(), Post: post, Passcode: passcode, Discriminator: discriminator,
		Info: root.BasicInfo{VendorName: "vclu-loom", VendorID: devcreds.VendorID, ProductName: "loom test device",
			ProductID: devcreds.ProductID, HardwareVersionString: "dev", SoftwareVersion: 1, SoftwareVersionString: "0.1-dev",
			UniqueID: "loom-dut"},
		Att:       devcreds.Attestation(),
		Interface: iface, NetworkInterfaces: netInterfaces(iface), BuildTime: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Logf: logf,
		OnAttributeChanged: func(c endpoint.Change) {
			if !c.Quiet {
				logf("attribute changed: endpoint %d cluster 0x%04X attribute 0x%04X", c.Endpoint, c.Cluster, c.Attribute)
			}
		}})
	if err != nil {
		return err
	}
	var lamp *devices.DimmableLight
	if lo.on {
		// The lamp driver: a real device would switch and dim here, outside the loop.
		l := devices.NewDimmableLight(n.Env(1), devices.LightConfig{
			SetOn:    func(on bool) error { return lo.output(logf, "on", on, lo.failOnOff) },
			SetLevel: func(v uint8) error { return lo.output(logf, "level", v, lo.failLevel) },
			Identify: func(active bool) error { logf("light: identify=%v", active); return nil },
		})
		lamp = l
		go func() { // Add waits for the loop, which starts below
			if err := n.Add(l.Endpoint); err != nil {
				logf("endpoint 1: %v", err)
				return
			}
			logf("endpoint 1: Dimmable Light")
		}()
	}
	bridgeReady := make(chan *dutBridge, 1)
	if bridged {
		go func() { // the bridge waits for the loop, which starts below
			d, err := newDUTBridge(n, logf, lo)
			if err != nil {
				logf("bridge: %v", err)
				return
			}
			bridgeReady <- d
			if pipe != "" {
				r, err := openPipe(pipe)
				if err != nil {
					logf("app pipe: %v", err)
					return
				}
				logf("app pipe: %s", pipe)
				d.servePipe(r)
			}
		}()
	}
	var br *dutBridge
	conn, err := transport.ListenUDP(addr, func(pk transport.Packet) { post(func() { n.Receive(pk) }) })
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	n.Bind(conn)
	logf("listening on %v", conn.LocalAddr())
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	// SIGUSR1 plays a wall switch: the application reports the light toggled (Report, not a command).
	wall, extra := make(chan os.Signal, 1), make(chan os.Signal, 1)
	if sig := wallSignal(); sig != nil {
		signal.Notify(wall, sig)
	}
	if sig := extraSignal(); sig != nil {
		signal.Notify(extra, sig)
	}
	for {
		select {
		case f := <-loop:
			f()
		case br = <-bridgeReady:
		case <-extra:
			if br != nil {
				go br.toggleExtra() // waits for the loop
			}
		case <-wall:
			if br != nil {
				go br.wall()
			}
			if lamp != nil {
				on := !lamp.OnOff.OnOff()
				logf("wall switch: report on=%v (%v)", on, lamp.OnOff.Report(on))
			}
		case <-stop:
			n.Close() // records ShutDown and reports it to subscribers
			logf("stopped")
			return nil
		}
	}
}

// netInterfaces reports the host interface for General Diagnostics NetworkInterfaces (11.12.6.1).
func netInterfaces(name string) func() []gd.NetworkInterface {
	return func() []gd.NetworkInterface {
		n := gd.NetworkInterface{Name: name, OffPremiseServicesReachableIPv4: dm.Null[bool](),
			OffPremiseServicesReachableIPv6: dm.Null[bool](), HardwareAddress: make([]byte, 6), Type: gd.InterfaceTypeEthernet}
		ifc, err := net.InterfaceByName(name)
		if err != nil {
			return []gd.NetworkInterface{n}
		}
		n.IsOperational = ifc.Flags&net.FlagUp != 0
		if l := len(ifc.HardwareAddr); l == 6 || l == 8 {
			n.HardwareAddress = ifc.HardwareAddr
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			p, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if v4 := p.IP.To4(); v4 != nil && len(n.IPv4Addresses) < 4 {
				n.IPv4Addresses = append(n.IPv4Addresses, v4)
			} else if v4 == nil && len(n.IPv6Addresses) < 8 {
				n.IPv6Addresses = append(n.IPv6Addresses, p.IP.To16())
			}
		}
		return []gd.NetworkInterface{n}
	}
}
