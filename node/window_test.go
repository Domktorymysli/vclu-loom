package node_test

import (
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/node"
)

// 5.4.2.3.1: the window opened at start, with VID and PID in the advertisement, closes
// after 15 minutes when Config.WindowTimeout is not set.
func TestSpecInitialWindowTimeout(t *testing.T) {
	r := newRig(t)
	start := r.w.Clock.Now()
	r.w.Clock.Set(start.Add(node.DefaultWindowTimeout - time.Second))
	if !r.devN.WindowOpen() {
		t.Fatal("window closed before 15 minutes")
	}
	r.w.Clock.Set(start.Add(node.DefaultWindowTimeout))
	if r.devN.WindowOpen() {
		t.Fatal("window open after 15 minutes")
	}
	if _, err := r.w.Pair(r.ctrl, r.dev, stacktest.Passcode); err == nil {
		t.Fatal("PASE after the window closed")
	}
}

// Timeouts outside 3 to 15 minutes are refused (5.4.2.3.1).
func TestWindowTimeoutBounds(t *testing.T) {
	for _, d := range []time.Duration{-time.Second, time.Minute, time.Hour} {
		cfg := newRig(t).devCfg
		cfg.WindowTimeout = d
		if _, err := node.New(cfg); err == nil {
			t.Fatalf("WindowTimeout %v accepted", d)
		}
	}
	r := newRig(t)
	r.w.Clock.Advance(node.DefaultWindowTimeout)
	for _, d := range []time.Duration{-time.Second, time.Minute, time.Hour} {
		if err := r.devN.OpenCommissioningWindow(d); err == nil || r.devN.WindowOpen() {
			t.Fatalf("a window of %v opened", d)
		}
	}
}

// After 20 failed PASE attempts closed the window (5.5.1), the application opens a new
// one (a user action, 5.4.2.2) with a fresh count, and the right passcode pairs.
func TestReopenWindowAfterPASEFailures(t *testing.T) {
	r := newRig(t)
	for range 20 {
		if _, err := r.w.Pair(r.ctrl, r.dev, 1234); err == nil {
			t.Fatal("wrong passcode paired")
		}
	}
	if r.devN.WindowOpen() {
		t.Fatal("window open after 20 failed attempts")
	}
	if err := r.devN.OpenCommissioningWindow(0); err != nil {
		t.Fatal(err)
	}
	if _, err := r.w.Pair(r.ctrl, r.dev, 1234); err == nil {
		t.Fatal("wrong passcode paired")
	}
	r.pair()
}
