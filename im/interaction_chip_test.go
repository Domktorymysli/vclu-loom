package im_test

import (
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Server-side cases of connectedhomeip src/app/tests/TestReadInteraction.cpp and
// TestCommandInteraction.cpp at 3e201930, over a PASE session in memory.

// TestReadHandlerMalformedReadRequest1 (:5628): an unterminated ReadRequest;
// TestReadHandlerMalformedReadRequest2 (:5672): an empty one. Both get INVALID_ACTION.
func TestCHIPReadHandlerMalformedReadRequest(t *testing.T) {
	x := newIMWorld(t)
	for _, b := range [][]byte{{0x15}, {0x15, 0x18}} {
		c := x.ctrl.Request(x.sess, im.OpReadRequest, b)
		x.w.Run(time.Millisecond)
		if st := lastStatus(t, c); st != im.InvalidAction {
			t.Fatalf("%x: %v", b, st)
		}
	}
}

// TestCommandHandler_UnicastMissingSuppressResponseAndTimedRequestAreFalse (:1883): an
// InvokeRequest without both flags is processed as untimed with a response.
func TestCHIPCommandHandlerMissingFlags(t *testing.T) {
	x := newIMWorld(t)
	b := mustTLVBytes(t, func(w *tlv.Writer) {
		w.StartStruct(tlv.Anonymous())
		w.StartArray(tlv.Context(2))
		_ = cmd(1, cmdPlain, nil).Encode(w, tlv.Anonymous())
		w.End()
		w.End()
	})
	c := x.ctrl.Request(x.sess, im.OpInvokeRequest, b)
	x.w.Run(time.Millisecond)
	r, err := im.DecodeInvokeResponse(c.Last().Payload)
	if err != nil || r.InvokeResponses[0].Status.Status.Status != im.Success {
		t.Fatalf("%+v %v", r, err)
	}
}

// TestCommandHandler_RejectMultipleCommandsWhenHandlerOnlySupportsOne (:2618),
// TestCommandHandler_RejectMultipleIdenticalCommands (:2514): with MaxPathsPerInvoke 1, INVALID_ACTION.
func TestCHIPCommandHandlerRejectMultiple(t *testing.T) {
	x := newIMWorld(t)
	for _, rs := range [][]im.CommandData{{cmd(1, cmdPlain, nil), cmd(1, cmdResponse, nil)}, {cmd(1, cmdPlain, nil), cmd(1, cmdPlain, nil)}} {
		c := x.ctrl.Request(x.sess, im.OpInvokeRequest, mustEncode(t, im.InvokeRequest{InvokeRequests: rs}))
		x.w.Run(time.Millisecond)
		if st := lastStatus(t, c); st != im.InvalidAction {
			t.Fatal(st)
		}
	}
}

func mustTLVBytes(t *testing.T, f func(w *tlv.Writer)) []byte {
	t.Helper()
	w := tlv.NewWriter()
	f(w)
	b, err := w.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
