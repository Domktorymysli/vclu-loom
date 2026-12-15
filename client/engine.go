package client

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/session"
)

// DefaultResponseTimeout bounds each wait for the device's next message once our request
// was acknowledged; an unacknowledged request fails earlier, through MRP.
const DefaultResponseTimeout = 15 * time.Second

var (
	// ErrTimeout: the device acknowledged the request but did not answer in time.
	ErrTimeout = errors.New("client: no response")
	// ErrClosed: the engine or the operation was closed.
	ErrClosed = errors.New("client: closed")
	// ErrNotActive: the session is gone.
	ErrNotActive = errors.New("client: session not active")
)

// Config configures an Engine.
type Config struct {
	Exchanges *exchange.Manager
	Clock     clock.Clock
	// Post runs timer callbacks on the loop; nil calls them directly (clock.Fake).
	Post func(func())
	// Rand draws resubscription jitter; nil is crypto/rand.
	Rand io.Reader
	// ResponseTimeout; 0 means DefaultResponseTimeout.
	ResponseTimeout time.Duration
	// Logf, when set, gets a line for subscription events.
	Logf func(format string, args ...any)
}

// Engine runs client interactions on one exchange manager. Loop only.
type Engine struct {
	cfg    Config
	subs   map[*Subscription]struct{}
	txns   map[*txn]struct{}
	closed bool
}

// NewEngine registers for unsolicited Interaction Model messages (subscription reports).
func NewEngine(cfg Config) *Engine {
	if cfg.ResponseTimeout == 0 {
		cfg.ResponseTimeout = DefaultResponseTimeout
	}
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	e := &Engine{cfg: cfg, subs: map[*Subscription]struct{}{}, txns: map[*txn]struct{}{}}
	cfg.Exchanges.Register(message.ProtocolInteractionModel, func(*exchange.Exchange) exchange.Delegate {
		return &unsolicited{e: e}
	})
	return e
}

// Close cancels every subscription, ends every interaction with ErrClosed and stops
// accepting reports.
func (e *Engine) Close() {
	if e.closed {
		return
	}
	e.closed = true
	e.cfg.Exchanges.Unregister(message.ProtocolInteractionModel)
	for s := range e.subs {
		s.stop(ErrClosed)
	}
	for t := range e.txns {
		t.finish(ErrClosed)
	}
}

func (e *Engine) logf(format string, args ...any) {
	if e.cfg.Logf != nil {
		e.cfg.Logf(format, args...)
	}
}

func (e *Engine) after(d time.Duration, f func()) clock.Timer {
	if p := e.cfg.Post; p != nil {
		return e.cfg.Clock.AfterFunc(d, func() { p(f) })
	}
	return e.cfg.Clock.AfterFunc(d, f)
}

// unsolicited takes a new exchange from the device: only subscription reports are expected.
type unsolicited struct {
	e   *Engine
	sub *Subscription
}

func (u *unsolicited) OnMessage(ex *exchange.Exchange, h *message.ProtocolHeader, p []byte) {
	if u.sub != nil {
		u.sub.onMessage(ex, h, p)
		return
	}
	if h.Opcode != im.OpReportData {
		sendStatus(ex, im.InvalidAction)
		ex.Close()
		return
	}
	rd, err := im.DecodeReportData(p)
	id, ok := rd.SubscriptionID.Get()
	if err != nil || !ok {
		sendStatus(ex, im.InvalidAction)
		ex.Close()
		return
	}
	s, _ := ex.Session().(*session.Secure)
	for sub := range u.e.subs {
		if sub.matches(id, s) {
			u.sub = sub
			sub.onUnsolicited(ex, &rd)
			return
		}
	}
	// No such subscription here: the publisher ends it (8.5.? ReadClient sends INVALID_SUBSCRIPTION).
	if !rd.SuppressResponse {
		sendStatus(ex, im.InvalidSubscription)
	}
	ex.Close()
}

func (u *unsolicited) OnDeliveryFailed(ex *exchange.Exchange, err error) {
	if u.sub != nil {
		u.sub.onDeliveryFailed(ex, err)
	}
}

func sendStatus(ex *exchange.Exchange, st im.Status) {
	b, _ := im.StatusResponse{Status: st}.Encode()
	_ = ex.Send(message.ProtocolInteractionModel, im.OpStatusResponse, b, 0)
}

// txn is one client exchange: a request, the device's messages, a response timer.
type txn struct {
	e      *Engine
	sess   *session.Secure
	ex     *exchange.Exchange
	timer  clock.Timer
	done   bool
	handle func(op uint8, p []byte)
	end    func(error)
}

func (e *Engine) start(s *session.Secure, handle func(op uint8, p []byte), end func(error)) (*txn, error) {
	if e.closed {
		return nil, ErrClosed
	}
	if s == nil || !s.Active() {
		return nil, ErrNotActive
	}
	t := &txn{e: e, sess: s, handle: handle, end: end}
	ex, err := e.cfg.Exchanges.NewExchange(s, t)
	if err != nil {
		return nil, err
	}
	t.ex = ex
	e.txns[t] = struct{}{}
	return t, nil
}

func (t *txn) arm() {
	if t.timer != nil {
		t.timer.Stop()
	}
	t.timer = t.e.after(t.e.cfg.ResponseTimeout, func() { t.finish(ErrTimeout) })
}

// send sends a message expecting an answer.
func (t *txn) send(op uint8, payload []byte) error {
	if err := t.ex.Send(message.ProtocolInteractionModel, op, payload, 0); err != nil {
		return err
	}
	t.arm()
	return nil
}

func (t *txn) OnMessage(_ *exchange.Exchange, h *message.ProtocolHeader, p []byte) {
	if t.done {
		return
	}
	if h.Protocol != message.ProtocolInteractionModel {
		t.finish(fmt.Errorf("%w: protocol %v", ErrMalformed, h.Protocol))
		return
	}
	t.arm()
	t.handle(h.Opcode, p)
}

func (t *txn) OnDeliveryFailed(_ *exchange.Exchange, err error) {
	t.finish(fmt.Errorf("client: %w", err))
}

// status answers the device with a StatusResponse.
func (t *txn) status(st im.Status) { sendStatus(t.ex, st) }

// fail answers a bad message with INVALID_ACTION (unless suppressed) and ends.
func (t *txn) fail(err error, suppress bool) {
	if !suppress && !t.done {
		t.status(im.InvalidAction)
	}
	t.finish(err)
}

func (t *txn) finish(err error) {
	if t.done {
		return
	}
	t.done = true
	delete(t.e.txns, t)
	if t.timer != nil {
		t.timer.Stop()
	}
	t.ex.Close()
	t.end(err)
}

// cancel ends the transaction without a callback.
func (t *txn) cancel() {
	t.end = func(error) {}
	t.finish(ErrClosed)
}

// statusError decodes a StatusResponse as the error it carries; SUCCESS is unexpected
// where data was due.
func statusError(p []byte) error {
	sr, err := im.DecodeStatusResponse(p)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if sr.Status == im.Success {
		return fmt.Errorf("%w: SUCCESS instead of data", ErrMalformed)
	}
	return sr.Status
}

// Defunct reports whether err means the session may be dead (an unacknowledged message),
// as CHIP marks a CASE session defunct (ExchangeContext::NotifyResponseTimeout).
func Defunct(err error) bool { return errors.Is(err, exchange.ErrDeliveryFailed) }
