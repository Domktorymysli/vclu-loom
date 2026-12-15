package client

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/session"
)

// Peer gives sessions to one node; a controller implements it. Loop only.
type Peer interface {
	// Session calls done, on the loop, with an active session to the node.
	Session(done func(s *session.Secure, err error))
	// Defunct marks a session that stopped answering, so the next Session makes a new one.
	Defunct(s *session.Secure)
}

// Node is the blocking client of one node. Its methods may be called from any goroutine
// but the loop's.
type Node struct {
	e    *Engine
	post func(func())
	peer Peer
}

// NewNode returns a client of the node behind peer; post runs a function on the loop
// that owns e.
func NewNode(e *Engine, post func(func()), peer Peer) *Node {
	return &Node{e: e, post: post, peer: peer}
}

// op starts one interaction on a session and calls end once.
type op func(s *session.Secure, end func(error)) (cancel func(), err error)

// run runs o on the loop with a session from the peer and waits. retry: a failure to
// deliver on a reused session is tried once more on a new one (reads only: idempotent).
func (n *Node) run(ctx context.Context, retry bool, o op) error {
	result := make(chan error, 1)
	var mu sync.Mutex
	var cancel func()
	canceled := false
	var attempt func(left int)
	attempt = func(left int) {
		n.peer.Session(func(s *session.Secure, err error) {
			mu.Lock()
			stop := canceled
			mu.Unlock()
			if stop {
				return
			}
			if err != nil {
				result <- err
				return
			}
			c, err := o(s, func(err error) {
				if err != nil && Defunct(err) {
					n.peer.Defunct(s)
					if left > 0 {
						attempt(left - 1)
						return
					}
				}
				result <- err
			})
			if err != nil {
				result <- err
				return
			}
			mu.Lock()
			cancel = c
			mu.Unlock()
		})
	}
	left := 0
	if retry {
		left = 1
	}
	n.post(func() { attempt(left) })
	select {
	case err := <-result:
		return err
	case <-ctx.Done():
		mu.Lock()
		canceled = true
		c := cancel
		mu.Unlock()
		if c != nil {
			n.post(c)
		}
		return ctx.Err()
	}
}

// Read reads attributes and events.
func (n *Node) Read(ctx context.Context, req im.ReadRequest) (Report, error) {
	var rep Report
	err := n.run(ctx, true, func(s *session.Secure, end func(error)) (func(), error) {
		return n.e.Read(s, req, func(r Report, err error) { rep = r; end(err) })
	})
	return rep, err
}

// Invoke invokes one command and returns its response.
func (n *Node) Invoke(ctx context.Context, c Command) (InvokeResult, error) {
	var res InvokeResult
	err := n.run(ctx, false, func(s *session.Secure, end func(error)) (func(), error) {
		return n.e.Invoke(s, c, func(r InvokeResult, err error) { res = r; end(err) })
	})
	return res, err
}

// Write writes attributes; timed > 0 makes it a Timed Write. The error is the first failed
// status; the statuses are returned in any case.
func (n *Node) Write(ctx context.Context, timed time.Duration, ws ...AttributeWrite) ([]im.AttributeStatus, error) {
	var out []im.AttributeStatus
	err := n.run(ctx, false, func(s *session.Secure, end func(error)) (func(), error) {
		return n.e.Write(s, ws, timed, func(st []im.AttributeStatus, err error) { out = st; end(err) })
	})
	if err != nil {
		return out, err
	}
	return out, WriteError(out)
}

// SubscribeOptions are the callbacks of a blocking subscription. They run on a goroutine of
// the subscription, one at a time and in order, never on the loop.
type SubscribeOptions struct {
	OnReport      func(Report)
	OnEstablished func(id uint32, maxInterval time.Duration)
	OnError       func(err error, retryIn time.Duration)
	// Resubscribe keeps the subscription alive after the first one is established.
	Resubscribe bool
}

// NodeSubscription is a subscription made by Node.Subscribe.
type NodeSubscription struct {
	n   *Node
	s   *Subscription
	q   *queue
	ctl sync.Once
}

// Subscribe subscribes and waits for the first SubscribeResponse (the priming report has been
// delivered by then); after that it resubscribes by itself when Resubscribe is set.
func (n *Node) Subscribe(ctx context.Context, req im.SubscribeRequest, o SubscribeOptions) (*NodeSubscription, error) {
	q := newQueue()
	first := make(chan error, 1)
	report := func(err error) {
		select {
		case first <- err:
		default:
		}
	}
	established, closeNow := false, false
	ns := &NodeSubscription{n: n, q: q}
	n.post(func() {
		s, err := n.e.Subscribe(SubscribeParams{Request: req, Session: n.peer.Session, Defunct: n.peer.Defunct,
			Resubscribe: true,
			OnReport: func(r Report) {
				if o.OnReport != nil {
					q.push(func() { o.OnReport(r) })
				}
			},
			OnEstablished: func(id uint32, mi time.Duration) {
				if !established {
					established = true
					report(nil)
				}
				if o.OnEstablished != nil {
					q.push(func() { o.OnEstablished(id, mi) })
				}
			},
			OnError: func(err error, retryIn time.Duration) {
				if !established || !o.Resubscribe {
					if !established {
						report(err)
					}
					if ns.s != nil {
						ns.s.Close()
					} else {
						closeNow = true
					}
					retryIn = -1
				}
				if o.OnError != nil && established {
					q.push(func() { o.OnError(err, retryIn) })
				}
			},
		})
		if err != nil {
			report(err)
			return
		}
		ns.s = s
		if closeNow {
			s.Close()
		}
	})
	select {
	case err := <-first:
		if err != nil {
			q.close()
			return nil, err
		}
		return ns, nil
	case <-ctx.Done():
		ns.Close()
		return nil, ctx.Err()
	}
}

// Close ends the subscription.
func (ns *NodeSubscription) Close() {
	ns.ctl.Do(func() {
		ns.n.post(func() {
			if ns.s != nil {
				ns.s.Close()
			}
		})
		ns.q.close()
	})
}

// queue runs callbacks in order on its own goroutine.
type queue struct {
	mu     sync.Mutex
	items  []func()
	wake   chan struct{}
	closed bool
}

func newQueue() *queue {
	q := &queue{wake: make(chan struct{}, 1)}
	go q.loop()
	return q
}

func (q *queue) push(f func()) {
	q.mu.Lock()
	if !q.closed {
		q.items = append(q.items, f)
	}
	q.mu.Unlock()
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

func (q *queue) close() {
	q.mu.Lock()
	q.closed = true
	q.items = nil
	q.mu.Unlock()
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

func (q *queue) loop() {
	for range q.wake {
		for {
			q.mu.Lock()
			if q.closed {
				q.mu.Unlock()
				return
			}
			if len(q.items) == 0 {
				q.mu.Unlock()
				break
			}
			f := q.items[0]
			q.items = q.items[1:]
			q.mu.Unlock()
			f()
		}
	}
}

// ErrNoValue is a read that returned no value for the asked path.
var ErrNoValue = errors.New("client: no value in the report")
