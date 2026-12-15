package controller

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	gc "github.com/Domktorymysli/vclu-loom/clusters/generalcommissioning"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/onboarding"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/transport"
)

func codeFor(disc uint16, passcode uint32) string {
	p := onboarding.Payload{Capabilities: onboarding.CapOnNetwork, HasCapabilities: true, Discriminator: onboarding.LongDiscriminator(disc), Passcode: passcode}
	s, _ := p.QRCode()
	return s
}

// start begins commissioning on the loop (the test goroutine) and returns a poll.
func (h *harness) start(c *Controller, req CommissionRequest) (*commissioning, func() (NodeInfo, error, bool)) {
	var n NodeInfo
	var err error
	done := false
	var cm *commissioning
	h.post(func() {
		cm, _ = c.startCommissioning(req, func(ni NodeInfo, e error) { n, err, done = ni, e, true })
	})
	h.settle()
	return cm, func() (NodeInfo, error, bool) { return n, err, done }
}

func (h *harness) until(limit time.Duration, cond func() bool) {
	end := h.w.Clock.Now().Add(limit)
	for !cond() {
		h.settle()
		if cond() || !h.advance(end) {
			break
		}
	}
	h.settle()
}

func stepOf(err error) Step {
	var ce *CommissionError
	if errors.As(err, &ce) {
		return ce.Step
	}
	return 0
}

// Port of connectedhomeip src/controller/tests/TestAutoCommissioner.cpp at 3e201930,
// NextCommissioningStage (:480): the stages follow AutoCommissioner's order for a node
// already on the network (kSecurePairing ... kSendComplete, no network setup, no time,
// no ICD).
func TestCHIPNextCommissioningStage(t *testing.T) {
	h := newHarness(t)
	dev := h.device("fd00::d", 3840)
	ctrl := h.controller("fd00::c", storage.NewMemory())
	var steps []Step
	ctrl.onStep = func(s Step) { steps = append(steps, s) }
	h.run(5 * time.Second)
	_, poll := h.start(ctrl, CommissionRequest{Code: dev.qr()})
	h.until(time.Minute, func() bool { _, _, d := poll(); return d })
	if _, err, _ := poll(); err != nil {
		t.Fatal(err)
	}
	want := []Step{StepDiscovery, StepPASE, StepReadInfo, StepArmFailSafe, StepRegulatory, StepAttestation, StepCSR,
		StepTrustedRoot, StepAddNOC, StepOperationalDiscovery, StepCASE, StepComplete}
	if len(steps) != len(want) {
		t.Fatalf("%v", steps)
	}
	for i := range want {
		if steps[i] != want[i] {
			t.Fatalf("%v", steps)
		}
	}
}

// Failure at each step (NextCommissioningStageAfterError :506: any error goes to cleanup):
// the device stops answering while the controller is at that step. The error names the
// step; once the node's fail-safe is over it is commissionable again and a second attempt
// succeeds.
func TestCommissionFailsAtEachStep(t *testing.T) {
	for _, s := range []Step{StepReadInfo, StepArmFailSafe, StepRegulatory, StepAttestation, StepCSR, StepTrustedRoot,
		StepAddNOC, StepCASE, StepComplete} {
		t.Run(s.String(), func(t *testing.T) {
			h := newHarness(t)
			dev := h.device("fd00::d", 3840)
			ctrl := h.controller("fd00::c", storage.NewMemory(), func(c *Config) { c.Discovery = nil; c.NoDiscovery = true })
			var cur Step
			ctrl.onStep = func(st Step) { cur = st }
			h.w.Net.Drop = func(p transport.Packet) bool { return (p.From == dev.addr || p.To == dev.addr) && cur == s }
			_, poll := h.start(ctrl, CommissionRequest{Code: dev.qr(), Address: dev.addr})
			h.until(5*time.Minute, func() bool { _, _, d := poll(); return d })
			_, err, done := poll()
			if !done || stepOf(err) != s || !errors.Is(err, exchange.ErrDeliveryFailed) && s != StepCASE {
				t.Fatalf("%v (done %v)", err, done)
			}
			if len(ctrl.busy) != 0 || len(ctrl.reg.nodes) != 0 {
				t.Fatal("controller state left")
			}
			h.w.Net.Drop = nil
			h.run(2 * time.Minute) // past the 60 s fail-safe
			if dev.n.Fabrics().Len() != 0 || dev.n.Fabrics().Pending() != nil || dev.n.Root().FailSafe.Armed() || !dev.n.WindowOpen() {
				t.Fatal("device not reverted")
			}
			_, poll = h.start(ctrl, CommissionRequest{Code: dev.qr(), Address: dev.addr})
			h.until(time.Minute, func() bool { _, _, d := poll(); return d })
			if n, err, _ := poll(); err != nil || n.NodeID == 0 {
				t.Fatalf("second attempt: %v", err)
			}
		})
	}
}

// A refusal the controller can see disarms the fail-safe at once (CleanupCommissioning:
// ArmFailSafe(0)): untrusted attestation (the default policy rejects CHIP's test
// credentials) and a regulatory location the node does not take.
func TestCommissionRefusedDisarms(t *testing.T) {
	cases := []struct {
		name string
		opt  func(*Config)
		req  func(*CommissionRequest)
		step Step
		is   error
	}{
		{"attestation", func(c *Config) { c.Attestation = AttestationConfig{} }, nil, StepAttestation, ErrUntrusted},
		{"attestation with a PAA but a development CD", func(c *Config) { c.Attestation = AttestationConfig{PAAs: StoreOf(testPAAStore())} },
			nil, StepAttestation, ErrUntrusted},
		{"regulatory", nil, func(r *CommissionRequest) { r.Location = dm.Some(gc.RegulatoryLocationTypeEnum(7)) }, StepRegulatory, ErrCommissioning},
		{"wrong passcode", nil, func(r *CommissionRequest) { r.Code = codeFor(3840, 34567890) }, StepPASE, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			dev := h.device("fd00::d", 3840)
			opts := []func(*Config){func(cf *Config) { cf.Discovery = nil; cf.NoDiscovery = true }}
			if c.opt != nil {
				opts = append(opts, c.opt)
			}
			ctrl := h.controller("fd00::c", storage.NewMemory(), opts...)
			req := CommissionRequest{Code: dev.qr(), Address: dev.addr}
			if c.req != nil {
				c.req(&req)
			}
			_, poll := h.start(ctrl, req)
			h.until(5*time.Minute, func() bool { _, _, d := poll(); return d })
			_, err, done := poll()
			if !done || stepOf(err) != c.step || (c.is != nil && !errors.Is(err, c.is)) {
				t.Fatalf("%v", err)
			}
			if dev.n.Root().FailSafe.Armed() || dev.n.Fabrics().Pending() != nil {
				t.Fatal("fail-safe still armed")
			}
		})
	}
}

// Canceling stops commissioning and disarms (NextStageStopCommissioning :495, CHIP_ERROR_CANCELLED).
func TestCommissionCanceled(t *testing.T) {
	h := newHarness(t)
	dev := h.device("fd00::d", 3840)
	ctrl := h.controller("fd00::c", storage.NewMemory())
	h.run(5 * time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	ctrl.onStep = func(s Step) {
		if s == StepCSR {
			cancel()
		}
	}
	var err error
	h.call(time.Minute, func() { _, err = ctrl.Commission(ctx, CommissionRequest{Code: dev.qr()}) })
	if !errors.Is(err, context.Canceled) || stepOf(err) == 0 {
		t.Fatal(err)
	}
	if dev.n.Root().FailSafe.Armed() || len(ctrl.busy) != 0 {
		t.Fatal("not cleaned up")
	}
}

// Ports of connectedhomeip src/controller/tests/TestSetUpCodePairer.cpp at 3e201930 on the
// candidate queue (SetUpCodePairerParameters::CanCoalesceWith, NotifyCommissionableDeviceDiscovered).
func TestCHIPSetUpCodePairerCoalescing(t *testing.T) {
	const a, b = 0xABC, 0xDEF
	global := netip.MustParseAddr("2001:db8::1")
	ll := netip.MustParseAddr("fe80::1")
	cand := func(addr netip.Addr, disc uint16) candidate {
		return candidate{addr: netip.AddrPortFrom(addr, 5540), discriminator: disc}
	}
	// CanCoalesce_NonLinkLocalSameAddressDifferentInterfaces (:265): a routable address loses its zone.
	ca := addrPorts([]netip.Addr{global.WithZone("en0")}, 5540)[0]
	cb := addrPorts([]netip.Addr{global.WithZone("en1")}, 5540)[0]
	if !(candidate{addr: ca, discriminator: a}).coalesces(candidate{addr: cb, discriminator: a}) {
		t.Fatal("global on two interfaces")
	}
	// CannotCoalesce_LinkLocalSameAddressDifferentInterfaces (:275)
	la := addrPorts([]netip.Addr{ll.WithZone("en0")}, 5540)[0]
	lb := addrPorts([]netip.Addr{ll.WithZone("en1")}, 5540)[0]
	if (candidate{addr: la, discriminator: a}).coalesces(candidate{addr: lb, discriminator: a}) {
		t.Fatal("link-local on two interfaces")
	}
	// CannotCoalesce_DifferentLongDiscriminator (:285)
	if cand(global, a).coalesces(cand(global, b)) {
		t.Fatal("discriminators")
	}
	// CannotCoalesce_DifferentMRPConfig (:295)
	x, y := cand(global, a), cand(global, a)
	x.params, x.hasParams = exchange.SessionParams{IdleInterval: time.Second}, true
	y.params, y.hasParams = exchange.SessionParams{IdleInterval: 2 * time.Second}, true
	if x.coalesces(y) {
		t.Fatal("MRP")
	}
	// CannotCoalesce_DifferentAddress (:308)
	if cand(global, a).coalesces(cand(netip.MustParseAddr("2001:db8::2"), a)) {
		t.Fatal("addresses")
	}
	// NotifyDiscovered_DropsDuplicateAddressesInOneRecord (:318)
	var q candidates
	for _, c := range candidatesOf(Commissionable{Addrs: addrPorts([]netip.Addr{global, global}, 5540)}) {
		q.add(c)
	}
	if len(q.queue) != 1 {
		t.Fatal(len(q.queue))
	}
	// NotifyDiscovered_CoalescesAcrossCallbacks (:335)
	q = candidates{}
	q.add(candidate{addr: ca, discriminator: a})
	q.add(candidate{addr: cb, discriminator: a})
	if len(q.queue) != 1 {
		t.Fatal(len(q.queue))
	}
	q.add(cand(netip.MustParseAddr("2001:db8::2"), a))
	if len(q.queue) != 2 {
		t.Fatal(len(q.queue))
	}
}

// PASEFailure_DNSSDStaysAlive (:184): PASE with a node that has the short discriminator but
// not the passcode fails; discovery goes on and the right node, appearing later, is used.
// TimeoutNoPASE_StopsAllTransports (:164): with no node, discovery ends at its timeout.
func TestCHIPSetUpCodePairerDiscovery(t *testing.T) {
	h := newHarness(t)
	wrong := h.device("fd00::e", 0xF01)
	wrong.cfg.Passcode = 0 // unused: its own passcode is the default
	ctrl := h.controller("fd00::c", storage.NewMemory())
	h.run(5 * time.Second)
	right := onboarding.Payload{Discriminator: onboarding.ShortDiscriminator(0xF), Passcode: 34567890}
	code, _ := right.ManualCode()
	cm, poll := h.start(ctrl, CommissionRequest{Code: code})
	h.until(15*time.Second, func() bool { return cm.lastErr != nil })
	if cm.lastErr == nil || cm.pase != nil {
		t.Fatal("PASE with the wrong node did not fail")
	}
	if cm.stopBrowse == nil {
		t.Fatal("discovery stopped after a PASE failure")
	}
	dev := h.device("fd00::d", 0xF42)
	dev.cfg.Passcode = 34567890
	dev.restart()
	h.until(time.Minute, func() bool { _, _, d := poll(); return d })
	if n, err, _ := poll(); err != nil || n.UniqueID != "loom-fd00::d" {
		t.Fatalf("%+v %v", n, err)
	}

	// No node at all: the discovery timeout ends it, and the browse is stopped.
	_, poll = h.start(ctrl, CommissionRequest{Code: codeFor(1234, 34567890)})
	h.until(time.Minute, func() bool { _, _, d := poll(); return d })
	if _, err, d := poll(); !d || stepOf(err) != StepDiscovery || !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	disc := ctrl.disc.(*MDNSDiscovery)
	disc.mu.Lock()
	left := len(disc.watchers)
	disc.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d watchers left", left)
	}
}

// DetectsCountryCodeExceedsBuffer (:93) and the other parameter checks: refused before anything
// is sent.
func TestCHIPCommissioningParameters(t *testing.T) {
	h := newHarness(t)
	ctrl := h.controller("fd00::c", storage.NewMemory())
	for _, req := range []CommissionRequest{
		{Code: "MT:-24J0AFN00KA0648G00", CountryCode: "XXX"},
		{Code: "garbage"},
		{Code: "MT:-24J0AFN00KA0648G00", NodeID: 0xFFFF_FFFF_0000_0001},
		{Code: "MT:-24J0AFN00KA0648G00", NodeID: ctrl.NodeID()},
	} {
		sent := h.w.Net.Sent
		_, poll := h.start(ctrl, req)
		if _, err, d := poll(); !d || stepOf(err) != StepDiscovery || h.w.Net.Sent != sent {
			t.Fatalf("%+v: %v", req, err)
		}
	}
}

// A phone's hand-off (Android CommissioningService: an IP address and port, passcode and
// discriminator of the window it opened): no commissionable discovery at all.
func TestCommissionHandOff(t *testing.T) {
	h := newHarness(t)
	dev := h.device("fd00::d", 3840)
	ctrl := h.controller("fd00::c", storage.NewMemory(), func(c *Config) { c.Discovery = nil; c.NoDiscovery = true })
	p := onboarding.Payload{Discriminator: onboarding.LongDiscriminator(3840), Passcode: testPasscode}
	_, poll := h.start(ctrl, CommissionRequest{Payload: &p, Address: dev.addr})
	h.until(time.Minute, func() bool { _, _, d := poll(); return d })
	if n, err, _ := poll(); err != nil || n.Address != dev.addr {
		t.Fatalf("%+v %v", n, err)
	}
}

// Close during commissioning ends it: with the controller's own loop stopped, no timer of
// the pending step can.
func TestCommissionClosed(t *testing.T) {
	silent, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()
	ctrl, err := New(Config{Store: storage.NewMemory(), Listen: netip.MustParseAddrPort("127.0.0.1:0"), NoDiscovery: true})
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	ctrl.onStep = func(s Step) {
		if s == StepPASE {
			close(started)
		}
	}
	res := make(chan error, 1)
	go func() {
		_, err := ctrl.Commission(context.Background(), CommissionRequest{Code: codeFor(3840, 20202021),
			Address: silent.LocalAddr().(*net.UDPAddr).AddrPort()})
		res <- err
	}()
	<-started
	_ = ctrl.Close()
	select {
	case err := <-res:
		if !errors.Is(err, ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Commission still waiting after Close")
	}
}
