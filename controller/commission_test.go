package controller

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/client"
	oo "github.com/Domktorymysli/vclu-loom/clusters/onoff"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/storage"
)

// The whole flow against our own node: discovery by the QR code's discriminator, PASE,
// attestation of CHIP's development credentials (test devices allowed), NOC, CASE,
// CommissioningComplete; then Basic Information, a toggle, a subscription that sees a
// change at the wall, and a controller restart that resumes CASE and resubscribes.
func TestCommissionAndControl(t *testing.T) {
	h := newHarness(t)
	dev := h.device("fd00::d", 3840)
	store := storage.NewMemory()
	ctrl := h.controller("fd00::c", store)
	h.run(5 * time.Second) // the device's advertisement settles

	var n NodeInfo
	var err error
	h.call(2*time.Minute, func() {
		n, err = ctrl.Commission(context.Background(), CommissionRequest{Code: dev.qr(), Label: "kitchen"})
	})
	if err != nil {
		t.Fatal(err)
	}
	if n.VendorID != 0xFFF1 || n.ProductID != 0x8000 || n.ProductName != "loom test light" || n.Label != "kitchen" || n.FabricIndex != 1 ||
		n.Address != dev.addr {
		t.Fatalf("%+v", n)
	}
	if !dev.logged("commissioned: fabric 1") || dev.n.WindowOpen() || dev.n.Root().FailSafe.Armed() {
		t.Fatal("device not committed")
	}

	var bi client.BasicInfo
	var on bool
	h.call(time.Minute, func() {
		nc, e := ctrl.Node(n.NodeID)
		if e != nil {
			err = e
			return
		}
		if bi, err = nc.BasicInformation(context.Background()); err != nil {
			return
		}
		if err = nc.Toggle(context.Background(), 1); err != nil {
			return
		}
		on, err = nc.OnOff(context.Background(), 1)
	})
	if err != nil || bi.VendorName != "vclu" || bi.UniqueID != "loom-fd00::d" || !on || len(dev.on) == 0 || !dev.on[len(dev.on)-1] {
		t.Fatalf("%+v %v %v %v", bi, on, dev.on, err)
	}

	// A subscription sees a change made at the wall.
	var mu sync.Mutex
	var seen []bool
	var sub *client.NodeSubscription
	onReport := func(r client.Report) {
		if v, ok := r.Attribute(1, oo.ID, uint32(oo.AttributeOnOff)); ok {
			b, _ := client.Decode(v, client.DecodeBool)
			mu.Lock()
			seen = append(seen, b)
			mu.Unlock()
		}
	}
	req := im.SubscribeRequest{MaxIntervalCeiling: 60, ReadRequest: im.ReadRequest{
		AttributeRequests: []im.AttributePath{client.Path(1, oo.ID, uint32(oo.AttributeOnOff))}, FabricFiltered: true}}
	h.call(time.Minute, func() {
		nc, _ := ctrl.Node(n.NodeID)
		sub, err = nc.Subscribe(context.Background(), req, client.SubscribeOptions{OnReport: onReport, Resubscribe: true})
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := dev.light.OnOff.Report(false); err != nil {
		t.Fatal(err)
	}
	h.run(5 * time.Second)
	waitFor(t, &mu, func() bool { return len(seen) >= 2 && !seen[len(seen)-1] })
	sub.Close()
	h.run(time.Second)

	// Restart the controller over the same store: the node is known, CASE resumes.
	if err := ctrl.Close(); err != nil {
		t.Fatal(err)
	}
	h.run(time.Second)
	ctrl2 := h.controller("fd00::c", store)
	if len(ctrl2.reg.all()) != 1 || ctrl2.NodeID() != ctrl.NodeID() {
		t.Fatal("registry or identity not restored")
	}
	resumed := dev.count("resumed true")
	h.call(time.Minute, func() {
		nc, _ := ctrl2.Node(n.NodeID)
		on, err = nc.OnOff(context.Background(), 1)
	})
	if err != nil || on || dev.count("resumed true") != resumed+1 {
		t.Fatalf("on %v err %v; resumed %d -> %d", on, err, resumed, dev.count("resumed true"))
	}
	// And a subscription again, alive across the device's restart (liveness, resubscribe).
	seen = nil
	h.call(time.Minute, func() {
		nc, _ := ctrl2.Node(n.NodeID)
		sub, err = nc.Subscribe(context.Background(), req, client.SubscribeOptions{OnReport: onReport, Resubscribe: true})
	})
	if err != nil {
		t.Fatal(err)
	}
	dev.restart()
	h.run(5 * time.Minute) // past max interval: liveness lapses, the controller resubscribes
	if err := dev.light.OnOff.Report(true); err != nil {
		t.Fatal(err)
	}
	h.run(5 * time.Second)
	waitFor(t, &mu, func() bool { return len(seen) >= 2 && seen[len(seen)-1] })
	sub.Close()
}

// waitFor waits for the subscription's callback goroutine to have delivered.
func waitFor(t *testing.T, mu *sync.Mutex, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		ok := cond()
		mu.Unlock()
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("callback not delivered")
		}
		time.Sleep(time.Millisecond)
	}
}
