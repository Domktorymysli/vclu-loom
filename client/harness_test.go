package client

import (
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/access"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/securechannel"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/tlv"
	"github.com/Domktorymysli/vclu-loom/transport"
)

type transportPacket = transport.Packet

// A device with an im.Server and a test cluster (like CHIP's UnitTesting cluster) on
// endpoint 1, a client Engine on the controller node, a PASE session between them.

const (
	testCluster  = 0xFFF1FC05
	attrInt8u    = 0x0000
	attrInt32u   = 0x0001 // writable
	attrListOct  = 0x0002 // writable list of octet strings
	attrListInt  = 0x0003 // writable list of uint8
	attrTimed    = 0x0004 // writable, timed
	cmdEcho      = 0x00   // answers cmdEchoResp with the request fields
	cmdEchoResp  = 0x01
	cmdNoResp    = 0x02 // SUCCESS
	cmdFail      = 0x03 // FAILURE with cluster status 7
	cmdTimedOnly = 0x04
)

type tcluster struct {
	version uint32
	values  map[uint32][]byte
	writes  []string
}

func (c *tcluster) Info() *im.ClusterInfo {
	return &im.ClusterInfo{ID: testCluster, Revision: 1, Attributes: []im.AttributeInfo{
		{ID: attrInt8u, Read: access.View},
		{ID: attrInt32u, Read: access.View, Write: access.Operate},
		{ID: attrListOct, Read: access.View, Write: access.Operate, List: true},
		{ID: attrListInt, Read: access.View, Write: access.Operate, List: true},
		{ID: attrTimed, Read: access.View, Write: access.Operate, Timed: true},
	}, Accepted: []im.CommandInfo{{ID: cmdEcho, Privilege: access.Operate}, {ID: cmdNoResp, Privilege: access.Operate},
		{ID: cmdFail, Privilege: access.Operate}, {ID: cmdTimedOnly, Privilege: access.Operate, Timed: true}},
		Generated: []uint32{cmdEchoResp}, Events: []im.EventInfo{{ID: 0}}}
}

func (c *tcluster) DataVersion() uint32 { return c.version }

func (c *tcluster) Read(_ *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	b, ok := c.values[attr]
	if !ok {
		w.Uint(t, 0)
		return w.Err()
	}
	r := tlv.NewReader(b)
	_ = r.Next()
	return w.Copy(t, r)
}

func (c *tcluster) Write(_ *im.Context, attr uint32, op im.ListOp, r *tlv.Reader) error {
	w := tlv.NewWriter()
	if op == im.Append {
		old := c.values[attr]
		or := tlv.NewReader(old)
		w.StartArray(tlv.Anonymous())
		if or.Next() == nil && or.Enter() == nil {
			for {
				more, err := dm.NextElem(or)
				if err != nil || !more {
					break
				}
				_ = w.Copy(tlv.Anonymous(), or)
			}
		}
		if err := w.Copy(tlv.Anonymous(), r); err != nil {
			return im.InvalidDataType
		}
		w.End()
		c.writes = append(c.writes, "append")
	} else {
		if err := w.Copy(tlv.Anonymous(), r); err != nil {
			return im.InvalidDataType
		}
		c.writes = append(c.writes, "replace")
	}
	b, _ := w.Bytes()
	c.values[attr] = b
	c.version++
	return nil
}

type rawFields []byte

func (f rawFields) EncodeTLV(w *tlv.Writer, t tlv.Tag) error {
	r := tlv.NewReader(f)
	if err := r.Next(); err != nil {
		return err
	}
	return w.Copy(t, r)
}

func (c *tcluster) Invoke(_ *im.Context, cmd uint32, r *tlv.Reader) (im.Response, error) {
	switch cmd {
	case cmdEcho:
		w := tlv.NewWriter()
		if err := w.Copy(tlv.Anonymous(), r); err != nil {
			return im.Response{}, im.InvalidCommand
		}
		b, _ := w.Bytes()
		return im.Response{Command: cmdEchoResp, Fields: rawFields(b)}, nil
	case cmdFail:
		return im.Response{}, im.ClusterStatus{Status: im.Failure, Cluster: 7}
	}
	return im.Response{}, nil
}

type tmodel struct{ c *tcluster }

func (m tmodel) Endpoints() []uint16 { return []uint16{1} }
func (m tmodel) Clusters(ep uint16) []im.Cluster {
	if ep != 1 {
		return nil
	}
	return []im.Cluster{m.c}
}
func (c *tcluster) set(attr uint32, v []tlv.Value) { c.values[attr], _ = tlv.Encode(v); c.version++ }

type world struct {
	t      *testing.T
	w      *stacktest.World
	ctrl   *stacktest.Node
	dev    *stacktest.Node
	sess   *session.Secure
	e      *Engine
	c      *tcluster
	server *im.Server
	events *im.EventStore
	logs   []string
}

func newWorld(t *testing.T) *world {
	w := stacktest.New(t)
	x := &world{t: t, w: w, ctrl: w.Node("fe80::c"), dev: w.Node("fe80::d"), c: &tcluster{values: map[uint32][]byte{}}}
	ev, err := im.NewEventStore(im.EventStoreConfig{Clock: w.Clock})
	if err != nil {
		t.Fatal(err)
	}
	x.events = ev
	x.server = im.NewServer(im.Config{Exchanges: x.dev.Ex, Clock: w.Clock, Model: tmodel{x.c}, Events: ev})
	if _, err := securechannel.NewResponder(securechannel.ResponderConfig{Sessions: x.dev.SM, Dispatcher: x.dev.Disp,
		Clock: w.Clock, Verifier: stacktest.Verifier(t), Params: securechannel.DefaultSessionParameters()}); err != nil {
		t.Fatal(err)
	}
	s, err := w.Pair(x.ctrl, x.dev, stacktest.Passcode)
	if err != nil {
		t.Fatal(err)
	}
	x.sess = s
	x.e = NewEngine(Config{Exchanges: x.ctrl.Ex, Clock: w.Clock, Logf: func(f string, a ...any) { x.logs = append(x.logs, f) }})
	return x
}

func (x *world) run() { x.w.Run(time.Second) }

func (x *world) read(req im.ReadRequest) (Report, error) {
	x.t.Helper()
	var rep Report
	var rerr error
	done := false
	if _, err := x.e.Read(x.sess, req, func(r Report, err error) { rep, rerr, done = r, err, true }); err != nil {
		x.t.Fatal(err)
	}
	x.w.RunUntil(func() bool { return done }, time.Minute)
	if !done {
		x.t.Fatal("read did not finish")
	}
	return rep, rerr
}

func (x *world) invoke(c Command) (InvokeResult, error) {
	x.t.Helper()
	var res InvokeResult
	var ierr error
	done := false
	if _, err := x.e.Invoke(x.sess, c, func(r InvokeResult, err error) { res, ierr, done = r, err, true }); err != nil {
		return res, err
	}
	x.w.RunUntil(func() bool { return done }, time.Minute)
	if !done {
		x.t.Fatal("invoke did not finish")
	}
	return res, ierr
}

func (x *world) write(timed time.Duration, ws ...AttributeWrite) ([]im.AttributeStatus, error) {
	x.t.Helper()
	var st []im.AttributeStatus
	var werr error
	done := false
	if _, err := x.e.Write(x.sess, ws, timed, func(s []im.AttributeStatus, err error) { st, werr, done = s, err, true }); err != nil {
		return nil, err
	}
	x.w.RunUntil(func() bool { return done }, time.Minute)
	if !done {
		x.t.Fatal("write did not finish")
	}
	return st, werr
}

func path(ep uint16, c, a uint32) im.AttributePath { return Path(ep, c, a) }

func u8list(n int) []tlv.Value {
	l := tlv.Value{Kind: tlv.KindArray}
	for i := 0; i < n; i++ {
		l.Children = append(l.Children, tlv.Value{Kind: tlv.KindUint, Uint: uint64(i % 256)})
	}
	return []tlv.Value{l}
}

// scripted replaces the device's Interaction Model with fixed answers to the first message
// of each exchange, to feed the client what a real server would not send.
type scripted struct {
	got     []uint8
	answers func(op uint8, p []byte) []stacktest.Msg
	queue   map[*exchange.Exchange][]stacktest.Msg
}

// OnMessage answers the first message of an exchange; each later message from the client
// (a StatusResponse) releases the next queued answer, as a real server paces chunks.
func (s *scripted) OnMessage(e *exchange.Exchange, h *message.ProtocolHeader, p []byte) {
	s.got = append(s.got, h.Opcode)
	q, ok := s.queue[e]
	if !ok {
		q = s.answers(h.Opcode, p)
	}
	if len(q) > 0 {
		_ = e.Send(message.ProtocolInteractionModel, q[0].Opcode, q[0].Payload, 0)
		q = q[1:]
	}
	s.queue[e] = q
}

func (s *scripted) OnDeliveryFailed(*exchange.Exchange, error) {}

func (x *world) script(answers func(op uint8, p []byte) []stacktest.Msg) *scripted {
	s := &scripted{answers: answers, queue: map[*exchange.Exchange][]stacktest.Msg{}}
	x.dev.Ex.Register(message.ProtocolInteractionModel, func(*exchange.Exchange) exchange.Delegate { return s })
	return s
}

func enc(t testing.TB, m interface{ Encode() ([]byte, error) }) []byte {
	t.Helper()
	b, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// statusOf returns the status of a StatusResponse payload, 0xFF otherwise.
func statusOf(op uint8, p []byte) im.Status {
	if op != im.OpStatusResponse {
		return 0xFF
	}
	s, err := im.DecodeStatusResponse(p)
	if err != nil {
		return 0xFF
	}
	return s.Status
}
