package controller

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"time"

	"github.com/Domktorymysli/vclu-loom/client"
	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/fabric"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/mdns"
	"github.com/Domktorymysli/vclu-loom/securechannel"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/transport"
)

// Defaults of Config.
const (
	DefaultVendorID         = 0xFFF1 // test vendor until there is a vendor ID
	DefaultFailSafe         = 60 * time.Second
	DefaultDiscoveryTimeout = 30 * time.Second
	DefaultResolveTimeout   = 5 * time.Second
	resumptionRecords       = 64
)

var (
	// ErrClosed is returned after Close.
	ErrClosed = errors.New("controller: closed")
	// ErrUnknownNode is a node ID the controller has not commissioned.
	ErrUnknownNode = errors.New("controller: unknown node")
	// ErrNotFound: the node could not be found on the network.
	ErrNotFound = errors.New("controller: node not found")
)

// Config configures a Controller.
type Config struct {
	// Store keeps the fabric, the CA keys (0600 with storage.File), the nodes and CASE
	// resumption records. Required.
	Store storage.Store
	Clock clock.Clock // default clock.Real()
	Rand  io.Reader   // default crypto/rand
	// Post runs a function on the loop that owns the controller; nil starts one.
	Post func(func())
	// Listen is the UDP address; the zero value is [::]:0. Unused with Transport.
	Listen netip.AddrPort
	// Transport, when set, opens the transport instead of UDP (tests).
	Transport func(h transport.Handler) (transport.Conn, error)
	// Discovery finds nodes; nil is mDNS on every interface (NewMDNSDiscovery).
	Discovery Discovery
	// NoDiscovery: no mDNS at all; nodes are reached by address only.
	NoDiscovery bool
	// FabricID of a new fabric; 0 draws one. VendorID is the admin vendor (AddNOC).
	FabricID uint64
	VendorID uint16
	// RootOnly issues NOCs from the root, without an intermediate.
	RootOnly    bool
	Attestation AttestationConfig
	// FailSafe is the ArmFailSafe expiry; 0 is DefaultFailSafe.
	FailSafe time.Duration
	// DiscoveryTimeout bounds finding a commissionable node; ResolveTimeout an operational one.
	DiscoveryTimeout, ResolveTimeout time.Duration
	// Logf, when set, gets a line per event; never secrets.
	Logf func(format string, args ...any)
}

// Controller is a commissioner and client of Matter nodes on its own fabric.
type Controller struct {
	cfg     Config
	post    func(func())
	stop    chan struct{}
	stopped chan struct{}

	ca      *ca
	fabrics *fabric.Table
	fabric  *fabric.Fabric
	ex      *exchange.Manager
	sm      *session.Manager
	disp    *securechannel.Dispatcher
	engine  *client.Engine
	resume  *securechannel.StoreResumption
	conn    transport.Conn
	disc    Discovery
	ownDisc *MDNSDiscovery
	reg     *registry
	peers   map[uint64]*peer
	busy    map[uint64]bool // node IDs being commissioned
	comms   map[*commissioning]struct{}
	onStep  func(Step) // tests: each commissioning step entered

	mu       sync.Mutex
	closed   bool
	closedCh chan struct{} // closed when Close returns: posts may be dropped
}

// New loads the controller's fabric from the store, or creates one, and starts listening.
func New(cfg Config) (*Controller, error) {
	if cfg.Store == nil {
		return nil, errors.New("controller: Config.Store is required")
	}
	if cfg.Clock == nil {
		cfg.Clock = clock.Real()
	}
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	if cfg.VendorID == 0 {
		cfg.VendorID = DefaultVendorID
	}
	if cfg.FailSafe == 0 {
		cfg.FailSafe = DefaultFailSafe
	}
	if cfg.DiscoveryTimeout == 0 {
		cfg.DiscoveryTimeout = DefaultDiscoveryTimeout
	}
	if cfg.ResolveTimeout == 0 {
		cfg.ResolveTimeout = DefaultResolveTimeout
	}
	c := &Controller{cfg: cfg, peers: map[uint64]*peer{}, busy: map[uint64]bool{}, comms: map[*commissioning]struct{}{},
		closedCh: make(chan struct{})}
	if err := c.loadFabric(); err != nil {
		return nil, err
	}
	reg, err := loadRegistry(cfg.Store)
	if err != nil {
		return nil, err
	}
	c.reg = reg
	if cfg.Post != nil {
		c.post = cfg.Post
	} else {
		c.startLoop()
	}
	c.ex = exchange.NewManager(exchange.Config{Clock: cfg.Clock, Rand: cfg.Rand, Post: c.post})
	if c.sm, err = session.NewManager(session.Config{Clock: cfg.Clock, Exchanges: c.ex, Rand: cfg.Rand}); err != nil {
		c.stopLoop()
		return nil, err
	}
	c.sm.OnClose(c.sessionClosed)
	c.disp = securechannel.NewDispatcher(c.ex)
	c.disp.OnCloseSession = c.sessionClosed
	c.resume = securechannel.NewStoreResumption(cfg.Store, resumptionRecords)
	c.engine = client.NewEngine(client.Config{Exchanges: c.ex, Clock: cfg.Clock, Post: c.post, Rand: cfg.Rand, Logf: cfg.Logf})
	handler := func(p transport.Packet) { c.post(func() { c.sm.Receive(p) }) }
	if cfg.Transport != nil {
		c.conn, err = cfg.Transport(handler)
	} else {
		addr := cfg.Listen
		if !addr.IsValid() {
			addr = netip.AddrPortFrom(netip.IPv6Unspecified(), 0)
		}
		c.conn, err = transport.ListenUDP(addr, handler)
	}
	if err != nil {
		c.stopLoop()
		return nil, err
	}
	c.sm.Bind(c.conn)
	switch {
	case cfg.Discovery != nil:
		c.disc = cfg.Discovery
	case !cfg.NoDiscovery:
		d, err := NewMDNSDiscovery(mdns.NewUDPNetwork(mdns.UDPConfig{IPv4: true}), cfg.Clock, cfg.Rand)
		if err != nil {
			_ = c.conn.Close()
			c.stopLoop()
			return nil, err
		}
		c.disc, c.ownDisc = d, d
	}
	c.logf("controller: fabric %#x node %#x (compressed fabric %016X), %d nodes", c.ca.fabricID, c.fabric.NodeID(),
		c.fabric.CompressedID(), len(c.reg.nodes))
	return c, nil
}

// loadFabric reads the CA and the controller's identity, creating them on first use. The
// CA goes to the store before the fabric, so a crash in between issues a new identity.
func (c *Controller) loadFabric() error {
	cfg := c.cfg
	now := cfg.Clock.Now
	var err error
	c.fabrics, err = fabric.New(fabric.Config{Store: cfg.Store, Now: func() (time.Time, bool) { return now(), true }})
	if err != nil {
		return fmt.Errorf("controller: fabric: %w", err)
	}
	c.ca, err = loadCA(cfg.Store, cfg.Rand, now)
	switch {
	case errors.Is(err, storage.ErrNotFound):
		if c.fabrics.Len() != 0 {
			return errors.New("controller: store has a fabric but no CA")
		}
		id := cfg.FabricID
		for id == 0 {
			if id, err = randomUint64(cfg.Rand); err != nil {
				return err
			}
		}
		if c.ca, err = newCA(id, cfg.RootOnly, cfg.Rand, now); err != nil {
			return err
		}
		if err := c.ca.save(cfg.Store); err != nil {
			return err
		}
	case err != nil:
		return err
	}
	switch all := c.fabrics.All(); len(all) {
	case 1:
		c.fabric = all[0]
		return nil
	case 0:
	default:
		return fmt.Errorf("controller: store has %d fabrics", len(all))
	}
	key, err := mcrypto.GenerateKey()
	if err != nil {
		return err
	}
	self, err := randomNodeID(cfg.Rand, func(uint64) bool { return false })
	if err != nil {
		return err
	}
	ch, err := c.ca.issue(self, key.PublicKey())
	if err != nil {
		return err
	}
	c.fabric, err = c.fabrics.Add(fabric.NewFabric{RCAC: ch.RCAC, ICAC: ch.ICAC, NOC: ch.NOC, Key: key,
		VendorID: cfg.VendorID, IPK: c.ca.ipk})
	return err
}

func (c *Controller) startLoop() {
	q := make(chan func(), 256)
	c.stop, c.stopped = make(chan struct{}), make(chan struct{})
	c.post = func(f func()) {
		select {
		case q <- f:
		case <-c.stop:
		}
	}
	go func() {
		defer close(c.stopped)
		for {
			select {
			case f := <-q:
				f()
			case <-c.stop:
				return
			}
		}
	}()
}

func (c *Controller) stopLoop() {
	if c.stop != nil {
		close(c.stop)
		<-c.stopped
	}
}

func (c *Controller) logf(format string, args ...any) {
	if c.cfg.Logf != nil {
		c.cfg.Logf(format, args...)
	}
}

// do runs f on the loop and waits for it to call done, or for ctx.
func (c *Controller) do(ctx context.Context, f func(done func())) error {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return ErrClosed
	}
	ch := make(chan struct{})
	var once sync.Once
	c.post(func() { f(func() { once.Do(func() { close(ch) }) }) })
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-c.closedCh:
		return ErrClosed
	}
}

// Close stops the controller: subscriptions end, sessions are dropped, the socket closes.
func (c *Controller) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()
	done := make(chan struct{})
	c.post(func() {
		for cm := range c.comms {
			cm.fail(ErrClosed)
		}
		c.engine.Close()
		for _, p := range c.peers {
			p.fail(ErrClosed)
		}
		close(done)
	})
	if c.cfg.Post == nil {
		<-done
	}
	err := c.conn.Close()
	if c.ownDisc != nil {
		_ = c.ownDisc.Close()
	}
	c.stopLoop()
	close(c.closedCh)
	return err
}

// NodeID returns the controller's own operational node ID.
func (c *Controller) NodeID() uint64 { return c.fabric.NodeID() }

// FabricID returns the fabric ID; CompressedFabricID the one in operational instance names.
func (c *Controller) FabricID() uint64 { return c.ca.fabricID }

// CompressedFabricID returns the compressed fabric identifier (4.3.2.2).
func (c *Controller) CompressedFabricID() uint64 { return c.fabric.CompressedID() }

// Nodes returns the commissioned nodes.
func (c *Controller) Nodes() []NodeInfo {
	var out []NodeInfo
	_ = c.do(context.Background(), func(done func()) { out = c.reg.all(); done() })
	return out
}

// NodeInfo returns one commissioned node.
func (c *Controller) NodeInfo(id uint64) (NodeInfo, bool) {
	var n NodeInfo
	var ok bool
	_ = c.do(context.Background(), func(done func()) { n, ok = c.reg.get(id); done() })
	return n, ok
}

// SetLabel sets the controller's own label of a node (not the node's NodeLabel).
func (c *Controller) SetLabel(id uint64, label string) error {
	var err error
	if derr := c.do(context.Background(), func(done func()) {
		defer done()
		n, ok := c.reg.get(id)
		if !ok {
			err = ErrUnknownNode
			return
		}
		n.Label = label
		err = c.reg.put(n)
	}); derr != nil {
		return derr
	}
	return err
}

// Node returns the client of a commissioned node; sessions are made (CASE, resumed when it
// can be) as needed and reused.
func (c *Controller) Node(id uint64) (*client.Node, error) {
	if _, ok := c.NodeInfo(id); !ok {
		return nil, ErrUnknownNode
	}
	return client.NewNode(c.engine, c.post, &nodePeer{c: c, id: id}), nil
}

// nodePeer is client.Peer for one node; its methods run on the loop.
type nodePeer struct {
	c  *Controller
	id uint64
}

func (n *nodePeer) Session(done func(*session.Secure, error)) { n.c.peerOf(n.id).session(done) }
func (n *nodePeer) Defunct(s *session.Secure)                 { n.c.peerOf(n.id).defunct(s) }

func (c *Controller) peerOf(id uint64) *peer {
	p := c.peers[id]
	if p == nil {
		p = &peer{c: c, id: id}
		c.peers[id] = p
	}
	return p
}

func (c *Controller) sessionClosed(s *session.Secure) {
	if s.Kind() != session.CASE {
		return
	}
	if p := c.peers[s.PeerNode()]; p != nil && p.s == s {
		p.s = nil
	}
}

// peer holds the CASE session to one node and the callers waiting for it.
type peer struct {
	c          *Controller
	id         uint64
	s          *session.Secure
	waiting    []func(*session.Secure, error)
	connecting bool
	gen        int // bumped by fail, so a late result of an old attempt is dropped
}

func (p *peer) session(done func(*session.Secure, error)) {
	if p.s != nil && p.s.Active() {
		done(p.s, nil)
		return
	}
	p.waiting = append(p.waiting, done)
	if !p.connecting {
		p.connect()
	}
}

func (p *peer) defunct(s *session.Secure) {
	if p.s == s {
		p.s = nil
	}
	if s != nil && s.Active() {
		s.Close()
	}
}

func (p *peer) fail(err error) {
	p.gen++
	p.connecting = false
	w := p.waiting
	p.waiting = nil
	for _, f := range w {
		f(nil, err)
	}
}

func (p *peer) established(s *session.Secure) {
	p.connecting = false
	p.s = s
	w := p.waiting
	p.waiting = nil
	for _, f := range w {
		f(s, nil)
	}
}

// connect finds the node (operational discovery, then its last address) and runs CASE,
// resuming when a record is kept (4.14.2.2).
func (p *peer) connect() {
	c := p.c
	info, ok := c.reg.get(p.id)
	if !ok && !c.busy[p.id] {
		p.fail(ErrUnknownNode)
		return
	}
	p.connecting = true
	gen := p.gen
	c.resolve(p.id, info.Address, func(addrs []netip.AddrPort) {
		if p.gen != gen {
			return
		}
		if len(addrs) == 0 {
			p.fail(fmt.Errorf("%w: node %016X", ErrNotFound, p.id))
			return
		}
		c.caseTo(p.id, addrs, func(s *session.Secure, err error) {
			if p.gen != gen {
				if s != nil {
					s.Close()
				}
				return
			}
			if err != nil {
				p.fail(err)
				return
			}
			if n, ok := c.reg.get(p.id); ok && n.Address != s.Peer() {
				n.Address = s.Peer()
				if err := c.reg.put(n); err != nil {
					c.logf("controller: node %016X: %v", p.id, err)
				}
			}
			p.established(s)
		})
	})
}

// resolve calls done with the node's operational addresses: those discovery reports
// within ResolveTimeout, the last known one after them (or alone).
func (c *Controller) resolve(id uint64, last netip.AddrPort, done func([]netip.AddrPort)) {
	finish := func(found []netip.AddrPort) {
		if last.IsValid() {
			dup := false
			for _, a := range found {
				dup = dup || a == last
			}
			if !dup {
				found = append(found, last)
			}
		}
		done(found)
	}
	if c.disc == nil {
		finish(nil)
		return
	}
	var stop func()
	var timer clock.Timer
	finished := false
	end := func(found []netip.AddrPort) {
		if finished {
			return
		}
		finished = true
		if timer != nil {
			timer.Stop()
		}
		if stop != nil {
			stop()
		}
		finish(found)
	}
	timer = c.after(c.cfg.ResolveTimeout, func() { end(nil) })
	stop = c.disc.Operational(c.fabric.CompressedID(), id, func(o Operational) {
		c.post(func() { end(o.Addrs) })
	})
	if finished && stop != nil {
		stop()
	}
}

// caseTo runs CASE to the first address that answers.
func (c *Controller) caseTo(id uint64, addrs []netip.AddrPort, done func(*session.Secure, error)) {
	var lastErr error
	var try func(i int)
	try = func(i int) {
		if i >= len(addrs) {
			done(nil, fmt.Errorf("controller: CASE to node %016X: %w", id, lastErr))
			return
		}
		_, err := securechannel.EstablishCASE(securechannel.CASEInitiatorConfig{Sessions: c.sm, Exchanges: c.ex,
			Clock: c.cfg.Clock, Post: c.post, Peer: addrs[i], Fabrics: c.fabrics, FabricIndex: c.fabric.Index(),
			PeerNodeID: id, Resumption: c.resume, Params: securechannel.DefaultSessionParameters(),
			Done: func(e securechannel.Established, err error) {
				if err != nil {
					lastErr = err
					c.logf("controller: CASE to %016X at %v: %v", id, addrs[i], err)
					try(i + 1)
					return
				}
				c.logf("controller: CASE to %016X at %v, resumed %v", id, addrs[i], e.Resumed)
				done(e.Session, nil)
			}})
		if err != nil {
			lastErr = err
			try(i + 1)
		}
	}
	try(0)
}

func (c *Controller) after(d time.Duration, f func()) clock.Timer {
	return c.cfg.Clock.AfterFunc(d, func() { c.post(f) })
}
