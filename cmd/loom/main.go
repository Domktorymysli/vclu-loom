// Command loom is a test controller like chip-tool, on the controller and client packages:
// each run loads the fabric and nodes from -store, does one thing and exits, so CASE
// resumption across runs is exercised. Used by contract/m5.
//
//	loom -store DIR commission CODE [-address HOST:PORT] [-label L]
//	loom -store DIR nodes
//	loom -store DIR basic NODE
//	loom -store DIR read NODE EP CLUSTER ATTR
//	loom -store DIR on|off|toggle NODE EP
//	loom -store DIR level NODE EP LEVEL
//	loom -store DIR subscribe NODE EP CLUSTER ATTR [-for 30s] [-max 10] [-then "toggle EP"]
//	loom -store DIR open-window NODE [-timeout 180s]
//	loom -store DIR remove NODE [-force]
//
// NODE is hexadecimal (as printed by commission). Numbers may be 0x-prefixed.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"github.com/Domktorymysli/vclu-loom/client"
	"github.com/Domktorymysli/vclu-loom/controller"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/mdns"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

func main() {
	g := flag.NewFlagSet("loom", flag.ExitOnError)
	dir := g.String("store", "", "controller state directory (required)")
	listen := g.String("listen", "[::]:0", "UDP address")
	ifaces := g.String("interfaces", "", "comma-separated interfaces for mDNS (default: all)")
	testDevices := g.Bool("test-devices", false, "trust connectedhomeip's test PAAs and development CDs")
	paaDir := g.String("paa-dir", "", "directory of trusted PAA certificates (DER or PEM)")
	timeout := g.Duration("timeout", 2*time.Minute, "overall timeout")
	verbose := g.Bool("v", false, "log controller events")
	_ = g.Parse(os.Args[1:])
	args := g.Args()
	if *dir == "" || len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: loom -store DIR COMMAND ARGS (see the package comment)")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	if err := run(ctx, opts{dir: *dir, listen: *listen, ifaces: *ifaces, testDevices: *testDevices, paaDir: *paaDir, verbose: *verbose}, args); err != nil {
		fmt.Fprintln(os.Stderr, "loom:", err)
		os.Exit(1)
	}
}

type opts struct {
	dir, listen, ifaces, paaDir string
	testDevices, verbose        bool
}

func newController(o opts) (*controller.Controller, error) {
	store, err := storage.Dir(o.dir)
	if err != nil {
		return nil, err
	}
	addr, err := netip.ParseAddrPort(o.listen)
	if err != nil {
		return nil, err
	}
	cfg := controller.Config{Store: store, Listen: addr, Attestation: controller.AttestationConfig{AllowTestDevices: o.testDevices}}
	if o.paaDir != "" {
		paas, err := controller.DirTrustStore(o.paaDir)
		if err != nil {
			return nil, err
		}
		cfg.Attestation.PAAs = controller.StoreOf(paas)
	}
	if o.ifaces != "" {
		d, err := controller.NewMDNSDiscovery(mdns.NewUDPNetwork(mdns.UDPConfig{Interfaces: strings.Split(o.ifaces, ","), IPv4: true}), nil, nil)
		if err != nil {
			return nil, err
		}
		cfg.Discovery = d
	}
	if o.verbose {
		cfg.Logf = func(f string, a ...any) { fmt.Fprintf(os.Stderr, time.Now().Format("15:04:05.000 ")+f+"\n", a...) }
	}
	return controller.New(cfg)
}

func num[T ~uint8 | ~uint16 | ~uint32 | ~uint64](s string, bits int) (T, error) {
	v, err := strconv.ParseUint(s, 0, bits)
	return T(v), err
}

func nodeID(s string) (uint64, error) {
	return strconv.ParseUint(strings.TrimPrefix(strings.ToLower(s), "0x"), 16, 64)
}

func need(args []string, n int, usage string) error {
	if len(args) < n {
		return fmt.Errorf("usage: %s", usage)
	}
	return nil
}

func run(ctx context.Context, o opts, args []string) error {
	c, err := newController(o)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	cmd, args := args[0], args[1:]
	if cmd == "commission" {
		f := flag.NewFlagSet("commission", flag.ExitOnError)
		address := f.String("address", "", "node address in commissioning mode (skips discovery)")
		label := f.String("label", "", "label")
		if err := need(args, 1, "commission CODE [-address HOST:PORT] [-label L]"); err != nil {
			return err
		}
		_ = f.Parse(args[1:])
		req := controller.CommissionRequest{Code: args[0], Label: *label}
		if *address != "" {
			if req.Address, err = netip.ParseAddrPort(*address); err != nil {
				return err
			}
		}
		n, err := c.Commission(ctx, req)
		if err != nil {
			return err
		}
		fmt.Printf("commissioned node %016X vendor 0x%04X product 0x%04X %q at %v fabric index %d\n", n.NodeID, n.VendorID,
			n.ProductID, n.ProductName, n.Address, n.FabricIndex)
		return nil
	}
	if cmd == "nodes" {
		for _, n := range c.Nodes() {
			fmt.Printf("node %016X vendor 0x%04X product 0x%04X %q label %q at %v\n", n.NodeID, n.VendorID, n.ProductID, n.ProductName, n.Label, n.Address)
		}
		return nil
	}
	if err := need(args, 1, cmd+" NODE ..."); err != nil {
		return err
	}
	id, err := nodeID(args[0])
	if err != nil {
		return err
	}
	if cmd == "remove" {
		f := flag.NewFlagSet("remove", flag.ExitOnError)
		force := f.Bool("force", false, "forget the node even if it cannot be told")
		_ = f.Parse(args[1:])
		if err := c.RemoveNode(ctx, id, controller.RemoveOptions{Force: *force}); err != nil {
			return err
		}
		fmt.Printf("removed node %016X\n", id)
		return nil
	}
	if cmd == "open-window" {
		f := flag.NewFlagSet("open-window", flag.ExitOnError)
		t := f.Duration("timeout", controller.MinWindowTimeout, "window timeout")
		_ = f.Parse(args[1:])
		w, err := c.OpenCommissioningWindow(ctx, id, controller.WindowOptions{Timeout: *t})
		if err != nil {
			return err
		}
		fmt.Printf("window open for %v: QR %s manual %s discriminator %d\n", w.Timeout, w.QRCode, w.ManualCode, w.Payload.Discriminator.Value)
		return nil
	}
	n, err := c.Node(id)
	if err != nil {
		return err
	}
	switch cmd {
	case "basic":
		bi, err := n.BasicInformation(ctx)
		if err != nil {
			return err
		}
		fmt.Printf("VendorName %q VendorID 0x%04X ProductName %q ProductID 0x%04X NodeLabel %q SoftwareVersion %d %q UniqueID %q\n",
			bi.VendorName, bi.VendorID, bi.ProductName, bi.ProductID, bi.NodeLabel, bi.SoftwareVersion, bi.SoftwareVersionString, bi.UniqueID)
		return nil
	case "on", "off", "toggle", "level":
		return action(ctx, n, cmd, args[1:])
	case "read":
		if err := need(args, 4, "read NODE EP CLUSTER ATTR"); err != nil {
			return err
		}
		p, err := attrPath(args[1:4])
		if err != nil {
			return err
		}
		rep, err := n.Read(ctx, im.ReadRequest{AttributeRequests: []im.AttributePath{p}, FabricFiltered: true})
		if err != nil {
			return err
		}
		printReport(rep)
		return nil
	case "subscribe":
		return subscribe(ctx, n, args[1:])
	}
	return fmt.Errorf("unknown command %q", cmd)
}

func action(ctx context.Context, n *client.Node, cmd string, args []string) error {
	if err := need(args, 1, cmd+" NODE EP"); err != nil {
		return err
	}
	ep, err := num[uint16](args[0], 16)
	if err != nil {
		return err
	}
	switch cmd {
	case "on":
		err = n.On(ctx, ep)
	case "off":
		err = n.Off(ctx, ep)
	case "toggle":
		err = n.Toggle(ctx, ep)
	case "level":
		if err := need(args, 2, "level NODE EP LEVEL"); err != nil {
			return err
		}
		l, perr := num[uint8](args[1], 8)
		if perr != nil {
			return perr
		}
		err = n.MoveToLevel(ctx, ep, l, dm.NonNull[uint16](0), true)
	}
	if err != nil {
		return err
	}
	fmt.Printf("%s %d: SUCCESS\n", cmd, ep)
	return nil
}

func attrPath(a []string) (im.AttributePath, error) {
	var p im.AttributePath
	for i, s := range a {
		if s == "*" {
			continue
		}
		v, err := strconv.ParseUint(s, 0, 32)
		if err != nil {
			return p, err
		}
		switch i {
		case 0:
			p.Endpoint = dm.Some(uint16(v))
		case 1:
			p.Cluster = dm.Some(uint32(v))
		case 2:
			p.Attribute = dm.Some(uint32(v))
		}
	}
	return p, nil
}

func printReport(rep client.Report) {
	for _, v := range rep.Attributes {
		if v.Status != nil {
			fmt.Printf("attribute %d/0x%04X/0x%04X: %v\n", v.Path.Endpoint, v.Path.Cluster, v.Path.Attribute, v.Status.Status)
			continue
		}
		vals, err := tlv.Decode(v.Data)
		s := fmt.Sprint(err)
		if err == nil && len(vals) == 1 {
			s = vals[0].String()
		}
		fmt.Printf("attribute %d/0x%04X/0x%04X = %s\n", v.Path.Endpoint, v.Path.Cluster, v.Path.Attribute, s)
	}
	for _, e := range rep.Events {
		fmt.Printf("event %d/0x%04X/0x%04X #%d\n", e.Path.Endpoint, e.Path.Cluster, e.Path.Event, e.Number)
	}
}

func subscribe(ctx context.Context, n *client.Node, args []string) error {
	if err := need(args, 3, "subscribe NODE EP CLUSTER ATTR [-for D] [-max S] [-then \"toggle EP\"]"); err != nil {
		return err
	}
	p, err := attrPath(args[:3])
	if err != nil {
		return err
	}
	f := flag.NewFlagSet("subscribe", flag.ExitOnError)
	dur := f.Duration("for", 30*time.Second, "how long to listen")
	maxInt := f.Uint("max", 10, "max interval ceiling, seconds")
	then := f.String("then", "", "a command for the same node once subscribed (on|off|toggle EP)")
	_ = f.Parse(args[3:])
	req := im.SubscribeRequest{MaxIntervalCeiling: uint16(*maxInt), ReadRequest: im.ReadRequest{AttributeRequests: []im.AttributePath{p}, FabricFiltered: true}}
	sub, err := n.Subscribe(ctx, req, client.SubscribeOptions{Resubscribe: true,
		OnReport: func(r client.Report) { fmt.Print("report: "); printReport(r) },
		OnEstablished: func(id uint32, mi time.Duration) {
			fmt.Printf("subscription 0x%08X established, max interval %v\n", id, mi)
		},
		OnError: func(err error, retry time.Duration) { fmt.Printf("subscription lost: %v; retry in %v\n", err, retry) },
	})
	if err != nil {
		return err
	}
	defer sub.Close()
	if *then != "" {
		parts := strings.Fields(*then)
		if err := action(ctx, n, parts[0], parts[1:]); err != nil {
			return err
		}
	}
	select {
	case <-time.After(*dur):
	case <-ctx.Done():
		if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return ctx.Err()
		}
	}
	return nil
}
