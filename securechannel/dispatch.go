package securechannel

import (
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/session"
)

// Handler takes an exchange opened by an unsolicited Secure Channel message and returns the
// delegate for its later messages, or nil when it is done (the exchange is then closed).
type Handler func(e *exchange.Exchange, h *message.ProtocolHeader, payload []byte) exchange.Delegate

// Dispatcher owns the Secure Channel protocol on an exchange manager and routes each new
// exchange by the opcode of its first message (Table 18): PBKDFParamRequest to PASE, Sigma1 to
// CASE. It handles CloseSession itself (4.11.1.4). Exchanges whose first opcode has no handler
// are acknowledged and closed.
type Dispatcher struct {
	ex       *exchange.Manager
	handlers map[uint8]Handler
	// OnCloseSession, when set, is told about a session the peer closed.
	OnCloseSession func(*session.Secure)
}

// NewDispatcher registers the Secure Channel protocol on ex.
func NewDispatcher(ex *exchange.Manager) *Dispatcher {
	d := &Dispatcher{ex: ex, handlers: map[uint8]Handler{}}
	d.handlers[OpStatusReport] = d.statusReport
	ex.Register(message.ProtocolSecureChannel, func(*exchange.Exchange) exchange.Delegate { return &dispatched{d: d} })
	return d
}

// Handle routes new exchanges starting with opcode op to h; a nil h removes the route.
func (d *Dispatcher) Handle(op uint8, h Handler) {
	if h == nil {
		delete(d.handlers, op)
		return
	}
	d.handlers[op] = h
}

// Exchanges returns the exchange manager the dispatcher is registered on.
func (d *Dispatcher) Exchanges() *exchange.Manager { return d.ex }

// dispatched is the delegate of an exchange until its first message picks the handler.
type dispatched struct {
	d    *Dispatcher
	next exchange.Delegate
	done bool
}

func (x *dispatched) OnMessage(e *exchange.Exchange, h *message.ProtocolHeader, payload []byte) {
	switch {
	case x.next != nil:
		x.next.OnMessage(e, h, payload)
		return
	case x.done:
		return
	}
	x.done = true
	if hd := x.d.handlers[h.Opcode]; hd != nil {
		x.next = hd(e, h, payload)
	}
	if x.next == nil {
		e.Close()
	}
}

func (x *dispatched) OnDeliveryFailed(e *exchange.Exchange, err error) {
	if x.next != nil {
		x.next.OnDeliveryFailed(e, err)
	}
}

// statusReport handles an unsolicited status report: CloseSession on a secure session closes
// it (4.11.1.4); anything else is dropped.
func (d *Dispatcher) statusReport(e *exchange.Exchange, _ *message.ProtocolHeader, payload []byte) exchange.Delegate {
	s, ok := e.Session().(*session.Secure)
	if !ok {
		return nil
	}
	r, err := DecodeStatusReport(payload)
	if err != nil || r.General != Success || r.Protocol != message.ProtocolSecureChannel || r.Code != CodeCloseSession {
		return nil
	}
	e.Close()
	s.Close()
	if d.OnCloseSession != nil {
		d.OnCloseSession(s)
	}
	return nil
}

// CloseSession tells the peer that s is closed, on a new exchange without the R flag, and
// removes the session (4.11.1.4).
func CloseSession(ex *exchange.Manager, s *session.Secure) error {
	defer s.Close()
	e, err := ex.NewExchange(s, nopDelegate{})
	if err != nil {
		return err
	}
	defer e.Close()
	return sendStatus(e, secureChannelReport(CodeCloseSession), exchange.NoAckRequest)
}

type nopDelegate struct{}

func (nopDelegate) OnMessage(*exchange.Exchange, *message.ProtocolHeader, []byte) {}
func (nopDelegate) OnDeliveryFailed(*exchange.Exchange, error)                    {}
