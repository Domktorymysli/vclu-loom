package controller

import (
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/behaviors/identify"
	"github.com/Domktorymysli/vclu-loom/behaviors/root"
	"github.com/Domktorymysli/vclu-loom/devices"
	"github.com/Domktorymysli/vclu-loom/internal/devcreds"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/mdns"
	"github.com/Domktorymysli/vclu-loom/node"
	"github.com/Domktorymysli/vclu-loom/onboarding"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/transport"
)

// The whole stack in memory: controllers and devices (node.Node with a Dimmable Light) on
// one fake clock, a transport.Network and an mdns.MemNetwork. The controllers' loop is the
// test goroutine: their posts queue here and drive() runs them with the network and timers.
// Blocking controller calls run on another goroutine (call); time moves only while that
// goroutine waits for the loop, so nothing depends on scheduling.

type harness struct {
	t    *testing.T
	w    *stacktest.World
	mnet *mdns.MemNetwork

	mu    sync.Mutex
	queue []func()
	wake  chan struct{}
	host  int
}

func newHarness(t *testing.T) *harness {
	return &harness{t: t, w: stacktest.New(t), mnet: mdns.NewMemNetwork(), wake: make(chan struct{}, 1)}
}

func (h *harness) post(f func()) {
	h.mu.Lock()
	h.queue = append(h.queue, f)
	h.mu.Unlock()
	select {
	case h.wake <- struct{}{}:
	default:
	}
}

func (h *harness) drain() int {
	n := 0
	for {
		h.mu.Lock()
		if len(h.queue) == 0 {
			h.mu.Unlock()
			return n
		}
		f := h.queue[0]
		h.queue = h.queue[1:]
		h.mu.Unlock()
		f()
		n++
	}
}

// settle runs posts and delivers packets until nothing moves.
func (h *harness) settle() {
	for i := 0; ; i++ {
		if i > 1_000_000 {
			h.t.Fatal("harness: no quiescence")
		}
		if h.drain()+h.w.Net.Flush()+h.mnet.Flush() == 0 {
			return
		}
	}
}

func (h *harness) queued() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.queue) > 0
}

// advance moves the fake clock to the next timer, at most to end; false when none is due.
func (h *harness) advance(end time.Time) bool {
	p := h.w.Clock.Pending()
	if len(p) == 0 || p[0].After(end) {
		return false
	}
	h.w.Clock.Set(p[0])
	return true
}

// run drives everything for d of fake time.
func (h *harness) run(d time.Duration) {
	end := h.w.Clock.Now().Add(d)
	for {
		h.settle()
		if !h.advance(end) {
			break
		}
	}
	h.w.Clock.Set(end)
	h.settle()
}

// call runs f, which makes blocking controller calls, on another goroutine and drives the
// world until it returns, for at most limit of fake time.
func (h *harness) call(limit time.Duration, f func()) {
	h.t.Helper()
	done := make(chan struct{})
	go apiGoroutine(f, done)
	end := h.w.Clock.Now().Add(limit)
	for {
		h.settle()
		select {
		case <-done:
			h.settle()
			return
		default:
		}
		if !apiBlocked() || h.queued() {
			runtime.Gosched()
			continue
		}
		if !h.advance(end) {
			// Nothing due: the call waits on something outside the world.
			select {
			case <-done:
				h.settle()
				return
			case <-h.wake:
				continue
			case <-time.After(5 * time.Second):
				h.t.Fatalf("harness: call stuck at %v", h.w.Clock.Now())
			}
		}
	}
}

//go:noinline
func apiGoroutine(f func(), done chan struct{}) {
	defer close(done)
	f()
}

// apiBlocked reports whether the goroutine of call waits on a channel or lock, read from
// the runtime's goroutine dump: deterministic, unlike a timed wait.
func apiBlocked() bool {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	for _, g := range strings.Split(string(buf[:n]), "\n\n") {
		if !strings.Contains(g, "controller.apiGoroutine") {
			continue
		}
		head, _, _ := strings.Cut(g, "\n")
		return !strings.Contains(head, "[running]") && !strings.Contains(head, "[runnable]")
	}
	return true
}

// controller makes a controller at addr (an IPv6 address) with the given store.
func (h *harness) controller(addr string, store storage.Store, opts ...func(*Config)) *Controller {
	h.t.Helper()
	ap := netip.AddrPortFrom(netip.MustParseAddr(addr), 5541)
	h.host++
	mh := h.mnet.NewHost(mdns.MemInterface{Interface: mdns.Interface{Index: h.host, Name: fmt.Sprintf("en%d", h.host),
		Addrs: []netip.Addr{ap.Addr()}, Prefixes: []netip.Prefix{netip.MustParsePrefix("fd00::/64")}}, Link: "lan"})
	disc, err := NewMDNSDiscovery(mh, h.w.Clock, nil)
	if err != nil {
		h.t.Fatal(err)
	}
	cfg := Config{Store: store, Clock: h.w.Clock, Post: h.post, Discovery: disc,
		Attestation: AttestationConfig{AllowTestDevices: true}, Logf: func(f string, a ...any) { h.t.Logf("ctrl "+f, a...) },
		Transport: func(hd transport.Handler) (transport.Conn, error) { return h.w.Net.Listen(ap, hd) }}
	for _, o := range opts {
		o(&cfg)
	}
	c, err := New(cfg)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = disc.Close() })
	return c
}

// device is a node.Node with a Dimmable Light on endpoint 1.
type device struct {
	h       *harness
	addr    netip.AddrPort
	store   *storage.Memory
	cfg     node.Config
	n       *node.Node
	conn    transport.Conn
	resp    *mdns.Responder
	light   *devices.DimmableLight
	on      []bool
	logs    []string
	logMu   sync.Mutex
	stopped bool
}

const testPasscode = 20202021

func (h *harness) device(addr string, discriminator uint16) *device {
	h.t.Helper()
	d := &device{h: h, addr: netip.AddrPortFrom(netip.MustParseAddr(addr), 5540), store: storage.NewMemory()}
	h.host++
	mh := h.mnet.NewHost(mdns.MemInterface{Interface: mdns.Interface{Index: h.host, Name: fmt.Sprintf("eth%d", h.host),
		Addrs: []netip.Addr{d.addr.Addr()}, Prefixes: []netip.Prefix{netip.MustParsePrefix("fd00::/64")}}, Link: "lan"})
	resp, err := mdns.NewResponder(mdns.ResponderConfig{Network: mh, Clock: h.w.Clock, HostName: fmt.Sprintf("0A0B0C0D0E%02X", h.host)})
	if err != nil {
		h.t.Fatal(err)
	}
	d.resp = resp
	d.cfg = node.Config{Store: d.store, Clock: h.w.Clock, Advertiser: node.NewMDNS(resp, 5540, nil),
		Info: root.BasicInfo{VendorName: "vclu", VendorID: devcreds.VendorID, ProductName: "loom test light",
			ProductID: devcreds.ProductID, HardwareVersionString: "1", SoftwareVersion: 1, SoftwareVersionString: "0.1", UniqueID: "loom-" + addr},
		Att:      root.Attestation{DAC: devcreds.DAC(), PAI: devcreds.PAI(), CD: devcreds.CD(), Key: devcreds.Key()},
		Passcode: testPasscode, Discriminator: discriminator, Salt: stacktest.Salt,
		Logf: func(f string, a ...any) {
			d.logMu.Lock()
			d.logs = append(d.logs, fmt.Sprintf(f, a...))
			d.logMu.Unlock()
		}}
	d.start()
	return d
}

func (d *device) start() {
	n, err := node.New(d.cfg)
	if err != nil {
		d.h.t.Fatal(err)
	}
	d.n = n
	env := n.Env(1)
	env.Go = func(f func()) { f() }
	env.Post = func(f func()) { f() }
	d.light = devices.NewDimmableLight(env, devices.LightConfig{
		SetOn:    func(on bool) error { d.on = append(d.on, on); return nil },
		SetLevel: func(uint8) error { return nil },
		Identify: func(bool) error { return nil },
		Effect:   func(identify.Effect) error { return nil },
	})
	if err := n.Add(d.light.Endpoint); err != nil {
		d.h.t.Fatal(err)
	}
	c, err := d.h.w.Net.Listen(d.addr, n.Receive)
	if err != nil {
		d.h.t.Fatal(err)
	}
	n.Bind(c)
	d.conn = c
	d.stopped = false
}

func (d *device) restart() {
	d.n.Close()
	_ = d.conn.Close()
	d.start()
}

func (d *device) logged(s string) bool {
	d.logMu.Lock()
	defer d.logMu.Unlock()
	for _, l := range d.logs {
		if strings.Contains(l, s) {
			return true
		}
	}
	return false
}

func (d *device) count(s string) int {
	d.logMu.Lock()
	defer d.logMu.Unlock()
	n := 0
	for _, l := range d.logs {
		if strings.Contains(l, s) {
			n++
		}
	}
	return n
}

// qr is the device's QR code; manual its manual pairing code.
func (d *device) qr() string {
	p := onboarding.Payload{VendorID: devcreds.VendorID, ProductID: devcreds.ProductID, Capabilities: onboarding.CapOnNetwork,
		HasCapabilities: true, Discriminator: onboarding.LongDiscriminator(d.cfg.Discriminator), Passcode: d.cfg.Passcode}
	s, err := p.QRCode()
	if err != nil {
		d.h.t.Fatal(err)
	}
	return s
}
