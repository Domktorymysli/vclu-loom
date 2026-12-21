package controller

import (
	"context"
	"errors"
	"testing"
	"time"

	oc "github.com/Domktorymysli/vclu-loom/clusters/operationalcredentials"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/transport"
)

// Multi-admin (5.6): controller A commissions the light and opens an enhanced window with a
// fresh verifier (11.19.8.1); controller B, another fabric, joins with the QR code A got.
// Both control the light; B removes itself (RemoveFabric, 11.18.6.12), A stays; then A
// removes itself and the light is commissionable again. The TC_CADMIN_1_3_4 sequence seen
// from the commissioner side.
func TestMultiAdmin(t *testing.T) {
	h := newHarness(t)
	dev := h.device("fd00::d", 3840)
	a := h.controller("fd00::a", storage.NewMemory())
	b := h.controller("fd00::b", storage.NewMemory())
	h.run(5 * time.Second)
	ctx := context.Background()
	var na, nb NodeInfo
	var w Window
	var err error
	h.call(time.Minute, func() { na, err = a.Commission(ctx, CommissionRequest{Code: dev.qr()}) })
	if err != nil {
		t.Fatal(err)
	}
	h.call(time.Minute, func() { w, err = a.OpenCommissioningWindow(ctx, na.NodeID, WindowOptions{}) })
	if err != nil || w.Payload.VendorID != 0xFFF1 || w.Payload.ProductID != 0x8000 || w.QRCode == "" || w.ManualCode == "" || w.Timeout != 180*time.Second {
		t.Fatalf("%+v %v", w, err)
	}
	if !dev.n.WindowOpen() {
		t.Fatal("window not open")
	}
	h.run(3 * time.Second) // the commissionable record of the new window
	h.call(time.Minute, func() { nb, err = b.Commission(ctx, CommissionRequest{Code: w.QRCode}) })
	if err != nil {
		t.Fatal(err)
	}
	if dev.n.Fabrics().Len() != 2 || nb.FabricIndex != 2 || dev.n.WindowOpen() {
		t.Fatalf("fabrics %d, index %d", dev.n.Fabrics().Len(), nb.FabricIndex)
	}
	// Both control the light.
	var on bool
	h.call(time.Minute, func() {
		cb, _ := b.Node(nb.NodeID)
		if err = cb.On(ctx, 1); err != nil {
			return
		}
		ca, _ := a.Node(na.NodeID)
		on, err = ca.OnOff(ctx, 1)
	})
	if err != nil || !on {
		t.Fatal(on, err)
	}
	// B leaves; A still works.
	h.call(time.Minute, func() { err = b.RemoveNode(ctx, nb.NodeID, RemoveOptions{}) })
	if err != nil || dev.n.Fabrics().Len() != 1 || len(b.reg.all()) != 0 {
		t.Fatalf("%v, %d fabrics", err, dev.n.Fabrics().Len())
	}
	h.call(time.Minute, func() {
		ca, _ := a.Node(na.NodeID)
		err = ca.Off(ctx, 1)
	})
	if err != nil {
		t.Fatal(err)
	}
	// The manual code works too (the short discriminator over mDNS).
	h.call(time.Minute, func() { w, err = a.OpenCommissioningWindow(ctx, na.NodeID, WindowOptions{}) })
	if err != nil {
		t.Fatal(err)
	}
	h.run(3 * time.Second)
	h.call(time.Minute, func() { nb, err = b.Commission(ctx, CommissionRequest{Code: w.ManualCode}) })
	if err != nil || dev.n.Fabrics().Len() != 2 {
		t.Fatal(err)
	}
	// A leaves too, then B; the light has no fabric and opens its window.
	h.call(time.Minute, func() {
		if err = a.RemoveNode(ctx, na.NodeID, RemoveOptions{}); err == nil {
			err = b.RemoveNode(ctx, nb.NodeID, RemoveOptions{})
		}
	})
	if err != nil || dev.n.Fabrics().Len() != 0 {
		t.Fatalf("%v, %d fabrics", err, dev.n.Fabrics().Len())
	}
}

// A node that cannot be reached is kept unless Force; Force forgets it.
func TestRemoveOffline(t *testing.T) {
	h := newHarness(t)
	dev := h.device("fd00::d", 3840)
	c := h.controller("fd00::c", storage.NewMemory(), func(cf *Config) { cf.ResolveTimeout = time.Second })
	h.run(5 * time.Second)
	ctx := context.Background()
	var n NodeInfo
	var err error
	h.call(time.Minute, func() { n, err = c.Commission(ctx, CommissionRequest{Code: dev.qr()}) })
	if err != nil {
		t.Fatal(err)
	}
	h.w.Net.Drop = func(p transport.Packet) bool { return p.To == dev.addr }
	h.call(5*time.Minute, func() { err = c.RemoveNode(ctx, n.NodeID, RemoveOptions{}) })
	if err == nil || len(c.reg.nodes) != 1 {
		t.Fatal("offline node removed without Force", err)
	}
	h.call(5*time.Minute, func() { err = c.RemoveNode(ctx, n.NodeID, RemoveOptions{Force: true}) })
	if err != nil || len(c.reg.nodes) != 0 {
		t.Fatal(err)
	}
	h.call(time.Minute, func() { _, err = c.Node(n.NodeID) })
	if !errors.Is(err, ErrUnknownNode) {
		t.Fatal(err)
	}
}

// Commissioning a node already on our fabric again: AddNOC answers FabricConflict, a NOCError
// that is also ErrCommissioning; the node keeps one fabric.
func TestCommissionTwiceFabricConflict(t *testing.T) {
	h := newHarness(t)
	dev := h.device("fd00::d", 3840)
	a := h.controller("fd00::a", storage.NewMemory())
	h.run(5 * time.Second)
	ctx := context.Background()
	var na NodeInfo
	var w Window
	var err error
	h.call(time.Minute, func() { na, err = a.Commission(ctx, CommissionRequest{Code: dev.qr()}) })
	if err != nil {
		t.Fatal(err)
	}
	h.call(time.Minute, func() { w, err = a.OpenCommissioningWindow(ctx, na.NodeID, WindowOptions{}) })
	if err != nil {
		t.Fatal(err)
	}
	h.run(3 * time.Second)
	h.call(time.Minute, func() { _, err = a.Commission(ctx, CommissionRequest{Code: w.QRCode}) })
	var ne *NOCError
	if !errors.As(err, &ne) || ne.Command != "AddNOC" || ne.Status != oc.NodeOperationalCertStatusFabricConflict ||
		!errors.Is(err, ErrCommissioning) {
		t.Fatalf("%v", err)
	}
	if dev.n.Fabrics().Len() != 1 || len(a.reg.all()) != 1 {
		t.Fatalf("fabrics %d, nodes %d", dev.n.Fabrics().Len(), len(a.reg.all()))
	}
}
