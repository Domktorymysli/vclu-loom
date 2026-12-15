package controller

import (
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/securechannel"
	"github.com/Domktorymysli/vclu-loom/storage"
)

// answerer gives each Interaction Model request of a commissioning the next fuzzed answer.
type answerer struct {
	answers [][]byte
	i       int
}

func (a *answerer) OnMessage(e *exchange.Exchange, h *message.ProtocolHeader, _ []byte) {
	if h.Opcode == im.OpStatusResponse || a.i >= len(a.answers) {
		return
	}
	b := a.answers[a.i]
	a.i++
	op := im.OpInvokeResponse
	if len(b) > 0 {
		op, b = b[0], b[1:]
	}
	_ = e.Send(message.ProtocolInteractionModel, op, b, 0)
}

func (a *answerer) OnDeliveryFailed(*exchange.Exchange, error) {}

// FuzzCommissioning: a device that does PASE right and then answers the commissioning
// requests with arbitrary messages. The controller never panics, always ends with an
// error naming a step, and keeps no state for the node.
func FuzzCommissioning(f *testing.F) {
	f.Add([]byte{im.OpReportData, 0x15, 0x36, 0x01, 0x18, 0x29, 0x04, 0x18}, []byte{im.OpInvokeResponse, 0x15, 0x28, 0x00, 0x36, 0x01, 0x18, 0x18}, []byte{})
	f.Add([]byte{im.OpStatusResponse, 0x15, 0x24, 0x00, 0x01, 0x18}, []byte{}, []byte{0x01})
	f.Fuzz(func(t *testing.T, a1, a2, a3 []byte) {
		h := newHarness(t)
		dev := h.w.Node("fd00::d")
		if _, err := securechannel.NewResponder(securechannel.ResponderConfig{Sessions: dev.SM, Dispatcher: dev.Disp,
			Clock: h.w.Clock, Verifier: stacktest.Verifier(t), Params: securechannel.DefaultSessionParameters()}); err != nil {
			t.Fatal(err)
		}
		ans := &answerer{answers: [][]byte{a1, a2, a3, a1, a2, a3}}
		dev.Ex.Register(message.ProtocolInteractionModel, func(*exchange.Exchange) exchange.Delegate { return ans })
		c := h.controller("fd00::c", storage.NewMemory(), func(cf *Config) { cf.Logf = nil; cf.Discovery = nil; cf.NoDiscovery = true })
		_, poll := h.start(c, CommissionRequest{Code: codeFor(3840, stacktest.Passcode), Address: dev.Addr})
		h.until(10*time.Minute, func() bool { _, _, d := poll(); return d })
		_, err, done := poll()
		if !done || err == nil || stepOf(err) == 0 {
			t.Fatalf("done %v: %v", done, err)
		}
		if len(c.busy) != 0 || len(c.reg.nodes) != 0 {
			t.Fatal("state left")
		}
	})
}
