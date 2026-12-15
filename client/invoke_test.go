package client

import (
	"errors"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Ports of the CommandSender cases of connectedhomeip src/app/tests/TestCommandInteraction.cpp
// at 3e201930, against the real server and the test cluster. Every case also checks that no
// exchange is left (GetNumActiveExchanges() == 0).

type fields []tlv.Value

func (f fields) EncodeTLV(w *tlv.Writer, t tlv.Tag) error {
	b, err := tlv.Encode([]tlv.Value{{Kind: tlv.KindStruct, Children: f}})
	if err != nil {
		return err
	}
	return rawFields(b).EncodeTLV(w, t)
}

func (x *world) noExchanges() {
	x.t.Helper()
	x.w.Run(time.Minute)
	if n := x.ctrl.Ex.Count(); n != 0 {
		x.t.Fatalf("%d client exchanges left", n)
	}
}

func TestCHIPCommandSenderSuccessResponseFlow(t *testing.T) { // :1761
	x := newWorld(t)
	res, err := x.invoke(Command{Endpoint: 1, Cluster: testCluster, Command: cmdNoResp})
	if err != nil || res.Fields != nil {
		t.Fatalf("%+v %v", res, err)
	}
	x.noExchanges()
}

func TestCHIPCommandSenderCommandSpecificResponseFlow(t *testing.T) { // :2439
	x := newWorld(t)
	res, err := x.invoke(Command{Endpoint: 1, Cluster: testCluster, Command: cmdEcho,
		Fields: fields{{Tag: tlv.Context(0), Kind: tlv.KindUint, Uint: 42}}})
	if err != nil || res.Path.Command.Or(0) != cmdEchoResp {
		t.Fatalf("%+v %v", res, err)
	}
	v, _ := tlv.Decode(res.Fields)
	if len(v) != 1 || v[0].Children[0].Uint != 42 {
		t.Fatalf("%v", v)
	}
	x.noExchanges()
}

func TestCHIPCommandSenderCommandFailureResponseFlow(t *testing.T) { // :2457, LegacyCallbackUnsupportedCommand :1631
	x := newWorld(t)
	if _, err := x.invoke(Command{Endpoint: 1, Cluster: testCluster, Command: 0x77}); !errors.Is(err, im.UnsupportedCommand) {
		t.Fatal(err)
	}
	// A cluster-specific status comes back whole.
	_, err := x.invoke(Command{Endpoint: 1, Cluster: testCluster, Command: cmdFail})
	var cs im.ClusterStatus
	if !errors.As(err, &cs) || cs.Cluster != 7 {
		t.Fatal(err)
	}
	if _, err := x.invoke(Command{Endpoint: 9, Cluster: testCluster, Command: cmdNoResp}); !errors.Is(err, im.UnsupportedEndpoint) {
		t.Fatal(err)
	}
	x.noExchanges()
}

func TestCHIPCommandSenderAbruptDestruction(t *testing.T) { // :2476: a cancel ends it quietly
	x := newWorld(t)
	called := false
	cancel, err := x.e.Invoke(x.sess, Command{Endpoint: 1, Cluster: testCluster, Command: cmdNoResp}, func(InvokeResult, error) { called = true })
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	x.noExchanges()
	if called {
		t.Fatal("callback after cancel")
	}
}

// Close ends an interaction waiting for its answer: its timers may never run again.
func TestEngineCloseEndsPending(t *testing.T) {
	x := newWorld(t)
	x.script(func(uint8, []byte) []stacktest.Msg { return nil })
	var got error
	called := 0
	if _, err := x.e.Invoke(x.sess, Command{Endpoint: 1, Cluster: testCluster, Command: cmdNoResp}, func(_ InvokeResult, err error) {
		called++
		got = err
	}); err != nil {
		t.Fatal(err)
	}
	x.w.Run(100 * time.Millisecond)
	x.e.Close()
	if called != 1 || !errors.Is(got, ErrClosed) {
		t.Fatalf("%d calls, %v", called, got)
	}
}

// Timed invoke (8.7, TestTimedHandler.cpp from the client side): a command that needs it
// fails without, succeeds with a Timed Request first; a refused Timed Request is the error.
func TestTimedInvoke(t *testing.T) {
	x := newWorld(t)
	if _, err := x.invoke(Command{Endpoint: 1, Cluster: testCluster, Command: cmdTimedOnly}); !errors.Is(err, im.NeedsTimedInteraction) {
		t.Fatal(err)
	}
	if _, err := x.invoke(Command{Endpoint: 1, Cluster: testCluster, Command: cmdTimedOnly, Timed: time.Second}); err != nil {
		t.Fatal(err)
	}
	if _, err := x.invoke(Command{Endpoint: 1, Cluster: testCluster, Command: cmdTimedOnly, Timed: 70 * time.Second}); err == nil {
		t.Fatal("timeout over 65535 ms accepted")
	}
	x.noExchanges()
	// A device answering the Timed Request with BUSY.
	b, _ := im.StatusResponse{Status: im.Busy}.Encode()
	sc := x.script(func(op uint8, _ []byte) []stacktest.Msg {
		if op == im.OpTimedRequest {
			return []stacktest.Msg{{Opcode: im.OpStatusResponse, Payload: b}}
		}
		return nil
	})
	if _, err := x.invoke(Command{Endpoint: 1, Cluster: testCluster, Command: cmdTimedOnly, Timed: time.Second}); !errors.Is(err, im.Busy) {
		t.Fatal(err)
	}
	if len(sc.got) != 1 {
		t.Fatalf("invoke sent after a refused Timed Request: %v", sc.got)
	}
}

// Responses the device should not send: another path, two responses, an empty response
// list, garbage. Each is an error, none panics.
func TestInvokeBadResponses(t *testing.T) {
	path := im.Concrete(1, testCluster, cmdEchoResp)
	other := im.Concrete(2, testCluster, cmdEchoResp)
	empty, _ := encodeElement(nil)
	for name, resp := range map[string][]byte{
		"other path":  enc(t, im.InvokeResponse{InvokeResponses: []im.InvokeResponseIB{{Command: &im.CommandData{Path: other, Fields: empty}}}}),
		"two":         enc(t, im.InvokeResponse{InvokeResponses: []im.InvokeResponseIB{{Command: &im.CommandData{Path: path, Fields: empty}}, {Command: &im.CommandData{Path: path, Fields: empty}}}}),
		"none":        enc(t, im.InvokeResponse{}),
		"garbage":     {0x15, 0x18, 0x18, 0x18},
		"status ok":   enc(t, im.StatusResponse{Status: im.Success}),
		"no response": nil,
	} {
		x := newWorld(t)
		op := im.OpInvokeResponse
		if name == "status ok" {
			op = im.OpStatusResponse
		}
		x.script(func(o uint8, _ []byte) []stacktest.Msg {
			if o == im.OpInvokeRequest && resp != nil {
				return []stacktest.Msg{{Opcode: op, Payload: resp}}
			}
			return nil
		})
		_, err := x.invoke(Command{Endpoint: 1, Cluster: testCluster, Command: cmdEcho})
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if name == "no response" && !errors.Is(err, ErrTimeout) {
			t.Fatalf("%s: %v", name, err)
		}
		if name == "no response" && Defunct(err) {
			t.Fatal("an acknowledged request marked the session defunct")
		}
	}
}

// A lost device: the request is never acknowledged, the error says the session may be dead.
func TestInvokeUnacknowledged(t *testing.T) {
	x := newWorld(t)
	x.w.Net.Drop = func(p transportPacket) bool { return p.To == x.dev.Addr }
	_, err := x.invoke(Command{Endpoint: 1, Cluster: testCluster, Command: cmdNoResp})
	if !Defunct(err) {
		t.Fatal(err)
	}
}

func TestDecodeInvokeResult(t *testing.T) {
	var r InvokeResult
	if err := r.Decode(&dmStruct{}); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	r.Fields = []byte{0x15}
	if err := r.Decode(&dmStruct{}); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
}

type dmStruct struct{ A uint8 }

func (s *dmStruct) DecodeTLV(r *tlv.Reader) error {
	if err := dm.EnterStruct(r); err != nil {
		return err
	}
	for {
		_, ok, err := dm.NextField(r)
		if err != nil || !ok {
			return err
		}
	}
}
