package im_test

import (
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/access"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/securechannel"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// The server on a device with a PASE session to a client, over the in-memory network.
type imWorld struct {
	w         *stacktest.World
	ctrl, dev *stacktest.Node
	sess      *session.Secure
	model     *mockModel
	cluster   *mockCluster
	server    *im.Server
}

func newIMWorld(t *testing.T) *imWorld {
	w := stacktest.New(t)
	x := &imWorld{w: w, ctrl: w.Node("fe80::c"), dev: w.Node("fe80::d")}
	x.model, x.cluster = testModel()
	x.server = im.NewServer(im.Config{Exchanges: x.dev.Ex, Clock: w.Clock, Model: x.model})
	if _, err := securechannel.NewResponder(securechannel.ResponderConfig{Sessions: x.dev.SM, Dispatcher: x.dev.Disp,
		Clock: w.Clock, Verifier: stacktest.Verifier(t), Params: securechannel.DefaultSessionParameters()}); err != nil {
		t.Fatal(err)
	}
	s, err := w.Pair(x.ctrl, x.dev, stacktest.Passcode)
	if err != nil {
		t.Fatal(err)
	}
	x.sess = s
	return x
}

func mustEncode(t *testing.T, m interface{ Encode() ([]byte, error) }) []byte {
	t.Helper()
	b, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func lastStatus(t *testing.T, c *stacktest.Call) im.Status {
	t.Helper()
	m := c.Last()
	if m.Opcode != im.OpStatusResponse {
		t.Fatalf("opcode %#x, want StatusResponse", m.Opcode)
	}
	s, err := im.DecodeStatusResponse(m.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return s.Status
}

// A chunked read over the network: each chunk waits for the client's StatusResponse (10.2.3).
func TestStackChunkedRead(t *testing.T) {
	x := newIMWorld(t)
	for _, a := range []uint32{attrA, attrTimed} {
		x.cluster.values[a], _ = tlv.Encode([]tlv.Value{{Kind: tlv.KindBytes, Bytes: make([]byte, 900)}})
	}
	x.cluster.values[attrList], _ = tlv.Encode([]tlv.Value{{Kind: tlv.KindArray, Children: []tlv.Value{{Kind: tlv.KindBytes, Bytes: make([]byte, 900)}}}})
	req := mustEncode(t, im.ReadRequest{AttributeRequests: []im.AttributePath{{Endpoint: dm.Some[uint16](1)}}, FabricFiltered: true})
	c := x.ctrl.Request(x.sess, im.OpReadRequest, req)
	c.Hold = true
	x.w.Run(time.Second)
	if len(c.Got) != 1 {
		t.Fatalf("%d messages before the first StatusResponse", len(c.Got))
	}
	c.Hold = false
	b, _ := im.StatusResponse{Status: im.Success}.Encode()
	c.Send(im.OpStatusResponse, b)
	x.w.Run(time.Second)
	rs := c.Reports()
	if len(rs) < 3 || !rs[len(rs)-1].SuppressResponse || rs[0].SuppressResponse || !rs[0].MoreChunked {
		t.Fatalf("%d reports", len(rs))
	}
	n := 0
	for _, r := range rs {
		n += len(r.AttributeReports)
	}
	if n != 9 { // every readable attribute of endpoint 1, attrRO included (PASE is Administer)
		t.Fatalf("%d attribute reports", n)
	}
}

// A client StatusResponse other than SUCCESS ends a chunked read (8.4.3.4 step 2.c).
func TestStackReadAborted(t *testing.T) {
	x := newIMWorld(t)
	x.cluster.values[attrA], _ = tlv.Encode([]tlv.Value{{Kind: tlv.KindBytes, Bytes: make([]byte, 1000)}})
	c := x.ctrl.Request(x.sess, im.OpReadRequest, mustEncode(t, im.ReadRequest{AttributeRequests: []im.AttributePath{{}}}))
	c.Hold = true
	x.w.Run(time.Second)
	b, _ := im.StatusResponse{Status: im.Failure}.Encode()
	c.Send(im.OpStatusResponse, b)
	x.w.Run(time.Second)
	if len(c.Got) != 1 {
		t.Fatalf("%d messages after FAILURE", len(c.Got))
	}
}

// Ports of connectedhomeip src/app/tests/TestTimedHandler.cpp at 3e201930: a Timed
// Request gets SUCCESS; the following Write or Invoke within the timeout is processed
// (an empty payload: an error, but not TIMEOUT); after it, TIMEOUT.
func TestCHIPTimedHandler(t *testing.T) {
	for _, op := range []uint8{im.OpInvokeRequest, im.OpWriteRequest} {
		// TestInvokeFastEnough (:131), TestWriteFastEnough (:136)
		x := newIMWorld(t)
		c := x.ctrl.Request(x.sess, im.OpTimedRequest, mustEncode(t, im.TimedRequest{Timeout: 1500}))
		x.w.Run(time.Millisecond)
		if lastStatus(t, c) != im.Success {
			t.Fatal("timed request refused")
		}
		c.Send(op, []byte{})
		x.w.Run(time.Millisecond)
		if st := lastStatus(t, c); st == im.Timeout || st == im.Success {
			t.Fatalf("op %#x fast enough: %v", op, st)
		}
		// TestInvokeTooSlow (:185), TestWriteTooSlow (:191)
		c = x.ctrl.Request(x.sess, im.OpTimedRequest, mustEncode(t, im.TimedRequest{Timeout: 50}))
		x.w.Run(time.Millisecond)
		x.w.Clock.Advance(75 * time.Millisecond)
		c.Send(op, []byte{})
		x.w.Run(time.Millisecond)
		if st := lastStatus(t, c); st != im.Timeout {
			t.Fatalf("op %#x too slow: %v", op, st)
		}
	}
	// TestInvokeNeverComes (:196): the server's exchange is cleaned up, here by the response timeout.
	x := newIMWorld(t)
	c := x.ctrl.Request(x.sess, im.OpTimedRequest, mustEncode(t, im.TimedRequest{Timeout: 50}))
	x.w.Run(time.Minute)
	if lastStatus(t, c) != im.Success || len(x.w.Clock.Pending()) != 0 {
		t.Fatalf("timers left: %v", x.w.Clock.Pending())
	}
}

// A timed invoke end to end, and the TimedRequest flag mismatches of 8.8.2.3 steps 2-3 and 8.7.2.3.
func TestSpecTimedFlags(t *testing.T) {
	x := newIMWorld(t)
	timedInvoke := mustEncode(t, im.InvokeRequest{TimedRequest: true, InvokeRequests: []im.CommandData{cmd(1, cmdTimed, nil)}})
	c := x.ctrl.Request(x.sess, im.OpTimedRequest, mustEncode(t, im.TimedRequest{Timeout: 500}))
	x.w.Run(time.Millisecond)
	c.Send(im.OpInvokeRequest, timedInvoke)
	x.w.Run(time.Millisecond)
	r, err := im.DecodeInvokeResponse(c.Last().Payload)
	if err != nil || r.InvokeResponses[0].Status.Status.Status != im.Success {
		t.Fatalf("%+v %v", r, err)
	}
	// TimedRequest set without a Timed Request.
	c = x.ctrl.Request(x.sess, im.OpInvokeRequest, timedInvoke)
	x.w.Run(time.Millisecond)
	if st := lastStatus(t, c); st != im.TimedRequestMismatch {
		t.Fatal(st)
	}
	// TimedRequest clear after a Timed Request.
	c = x.ctrl.Request(x.sess, im.OpTimedRequest, mustEncode(t, im.TimedRequest{Timeout: 500}))
	x.w.Run(time.Millisecond)
	c.Send(im.OpWriteRequest, mustEncode(t, wreq(wdata(ap(1, testCluster, attrTimed), 1))))
	x.w.Run(time.Millisecond)
	if st := lastStatus(t, c); st != im.TimedRequestMismatch {
		t.Fatal(st)
	}
}

// 8.2.5.3: an unexpected or malformed action gets INVALID_ACTION.
func TestSpecUnexpectedActions(t *testing.T) {
	x := newIMWorld(t)
	for op, want := range map[uint8]im.Status{
		im.OpReportData: im.InvalidAction, 0x42: im.InvalidAction, im.OpReadRequest: im.InvalidAction,
		im.OpSubscribeRequest: im.InvalidAction,
	} {
		payload := []byte{0x15, 0x18} // a Read or Subscribe without its mandatory fields is malformed
		c := x.ctrl.Request(x.sess, op, payload)
		x.w.Run(time.Millisecond)
		if st := lastStatus(t, c); st != want {
			t.Errorf("opcode %#x: %v", op, st)
		}
	}
}

// Write and invoke over the network, and an action run after the response.
func TestStackWriteInvoke(t *testing.T) {
	x := newIMWorld(t)
	c := x.ctrl.Request(x.sess, im.OpWriteRequest, mustEncode(t, wreq(wdata(ap(1, testCluster, attrA), 3))))
	x.w.Run(time.Millisecond)
	wr, err := im.DecodeWriteResponse(c.Last().Payload)
	if err != nil || len(wr.WriteResponses) != 1 || wr.WriteResponses[0].Status.Status != im.Success {
		t.Fatalf("%+v %v", wr, err)
	}
	after := false
	x.cluster.invoke = func(ctx *im.Context, _ uint32, _ *tlv.Reader) (im.Response, error) {
		ctx.After(func() { after = true })
		return im.Response{Command: 0x10, Fields: &echo{}}, nil
	}
	c = x.ctrl.Request(x.sess, im.OpInvokeRequest, mustEncode(t, im.InvokeRequest{InvokeRequests: []im.CommandData{cmd(1, cmdResponse, nil)}}))
	x.w.Run(time.Millisecond)
	r, err := im.DecodeInvokeResponse(c.Last().Payload)
	if err != nil || r.InvokeResponses[0].Command == nil || !after {
		t.Fatalf("%+v %v after=%v", r, err, after)
	}
	// The PASE subject reached the cluster: it is a commissioning PASE subject with no fabric.
	if sd := x.server.Subject(x.devSession(t)); !sd.IsCommissioning || sd.FabricIndex != 0 {
		t.Fatalf("%+v", sd)
	}
}

func (x *imWorld) devSession(t *testing.T) *session.Secure {
	s := x.dev.SM.Find(x.sess.PeerSessionID())
	if s == nil {
		t.Fatal("device session")
	}
	return s
}

// A chunked write whose first chunk revokes the writer's own access (an ACL replace)
// keeps the access decided for the transaction (CHIP WriteHandler mACLCheckCache).
func TestStackChunkedWriteKeepsAccess(t *testing.T) {
	w := stacktest.New(t)
	ctrl, dev := w.Node("fe80::c"), w.Node("fe80::d")
	model, cl := testModel()
	revoked := false
	cl.writeHook = func() { revoked = true }
	im.NewServer(im.Config{Exchanges: dev.Ex, Clock: w.Clock, Model: model,
		Access: func(sd access.SubjectDescriptor, p access.RequestPath, want access.Privilege) bool { return !revoked }})
	if _, err := securechannel.NewResponder(securechannel.ResponderConfig{Sessions: dev.SM, Dispatcher: dev.Disp,
		Clock: w.Clock, Verifier: stacktest.Verifier(t), Params: securechannel.DefaultSessionParameters()}); err != nil {
		t.Fatal(err)
	}
	s, err := w.Pair(ctrl, dev, stacktest.Passcode)
	if err != nil {
		t.Fatal(err)
	}
	listPath := ap(1, testCluster, attrA)
	first := wreq(wdata(listPath, 1))
	first.MoreChunked = true
	c := ctrl.Request(s, im.OpWriteRequest, mustEncode(t, first))
	w.Run(time.Millisecond)
	c.Send(im.OpWriteRequest, mustEncode(t, wreq(wdata(listPath, 2))))
	w.Run(time.Millisecond)
	if len(c.Got) != 2 {
		t.Fatalf("%d responses", len(c.Got))
	}
	r, err := im.DecodeWriteResponse(c.Got[1].Payload)
	if err != nil || r.WriteResponses[0].Status.Status != im.Success || !revoked {
		t.Fatalf("second chunk: %+v %v", r, err)
	}
	// A new transaction sees the revocation.
	c = ctrl.Request(s, im.OpWriteRequest, mustEncode(t, wreq(wdata(listPath, 3))))
	w.Run(time.Millisecond)
	if r, _ := im.DecodeWriteResponse(c.Last().Payload); r.WriteResponses[0].Status.Status != im.UnsupportedAccess {
		t.Fatalf("new transaction: %+v", r)
	}
}

// Context.After runs even when the response cannot be sent (too large for a message).
func TestStackAfterRunsWithoutResponse(t *testing.T) {
	x := newIMWorld(t)
	after := false
	x.cluster.invoke = func(ctx *im.Context, _ uint32, _ *tlv.Reader) (im.Response, error) {
		ctx.After(func() { after = true })
		return im.Response{Command: 0x10, Fields: big{}}, nil
	}
	c := x.ctrl.Request(x.sess, im.OpInvokeRequest, mustEncode(t, im.InvokeRequest{InvokeRequests: []im.CommandData{cmd(1, cmdResponse, nil)}}))
	x.w.Run(time.Millisecond)
	if st := lastStatus(t, c); st != im.ResourceExhausted || !after {
		t.Fatalf("status %v, after ran %v", st, after)
	}
}

// big is a response larger than any message.
type big struct{}

func (big) EncodeTLV(w *tlv.Writer, t tlv.Tag) error {
	w.StartStruct(t)
	w.OctetString(tlv.Context(0), make([]byte, 2000))
	w.End()
	return w.Err()
}
