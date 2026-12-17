// Package node is the device side of the stack: it owns the session, exchange and
// Secure Channel layers, the fabric table, the Access Control List, the Interaction
// Model server and the endpoints, opens the commissioning window (PASE) and serves
// CASE for every fabric. matter.js counterpart: node (ServerNode).
// CONFORMANCE.md lists the tests.
//
// A Node runs on one loop (architecture, design decision 1): its handlers and
// timers arrive through Config.Post; nothing in it is safe for concurrent use.
package node

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Domktorymysli/vclu-loom/access"
	"github.com/Domktorymysli/vclu-loom/behaviors/root"
	"github.com/Domktorymysli/vclu-loom/clock"
	desc "github.com/Domktorymysli/vclu-loom/clusters/descriptor"
	gd "github.com/Domktorymysli/vclu-loom/clusters/generaldiagnostics"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/fabric"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/securechannel"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/transport"
)

// Commissionable is what the commissionable node advertisement carries (4.3.1).
type Commissionable struct {
	Discriminator uint16
	VendorID      uint16
	ProductID     uint16
	Mode          uint8 // commissioning mode: 1 basic, 2 enhanced (4.3.1.3 CM)
	DeviceType    uint32
}

// Advertiser publishes the node over DNS-SD (4.3); the mdns package implements it.
type Advertiser interface {
	Commissionable(c Commissionable) error
	StopCommissionable()
	Operational(compressedFabricID, nodeID uint64) error
	StopOperational(compressedFabricID, nodeID uint64)
}

// NopAdvertiser advertises nothing (commissioning by IP address).
type NopAdvertiser struct{}

func (NopAdvertiser) Commissionable(Commissionable) error { return nil }
func (NopAdvertiser) StopCommissionable()                 {}
func (NopAdvertiser) Operational(uint64, uint64) error    { return nil }
func (NopAdvertiser) StopOperational(uint64, uint64)      {}

// Config configures a Node.
type Config struct {
	Store storage.Store // required
	Clock clock.Clock   // required
	// Post runs timer callbacks on the node loop; nil calls them directly (clock.Fake),
	// and then the node takes no calls from other goroutines: Report answers ErrNoLoop
	// and Add/Remove must run on the goroutine driving the node.
	Post func(func())
	Rand io.Reader // nil is crypto/rand
	Info root.BasicInfo
	Att  root.Attestation
	// Passcode and Discriminator of the onboarding payload (5.1.1.6, 5.1.1.5).
	Passcode      uint32
	Discriminator uint16
	// Iterations and Salt of the passcode verifier; 0 and nil: 1000 and a random 32-byte salt.
	Iterations uint32
	Salt       []byte
	// Interface names the network interface for Network Commissioning.
	Interface string
	// NetworkInterfaces is General Diagnostics NetworkInterfaces; nil lists Interface by name only.
	NetworkInterfaces func() []gd.NetworkInterface
	Advertiser        Advertiser // nil: NopAdvertiser
	// BuildTime is the firmware build time, the initial Last Known Good Time (3.5.6.1).
	BuildTime time.Time
	// WindowTimeout bounds the commissioning window opened when the node has no fabric:
	// 3 to 15 minutes (5.4.2.3.1), 0 is DefaultWindowTimeout. OpenCommissioningWindow opens another.
	WindowTimeout time.Duration
	// Logf, when set, gets a line for each lifecycle event; never secrets.
	Logf func(format string, args ...any)
	// InvokeTimeout bounds how long a command waits for the application's output before it
	// is answered TIMEOUT; 0 is im.DefaultInvokeTimeout (5 s). Keep it below a controller's
	// response timeout (about 10.5 s for CHIP on a LAN).
	InvokeTimeout time.Duration
	// MaxPendingInvokes and MaxPendingInvokesPerSession cap the commands waiting for the
	// application, in all and per session; past them BUSY. 0: im.DefaultMaxPendingInvokes (32)
	// and im.DefaultMaxPendingInvokesPerSession (8); negative values are refused.
	MaxPendingInvokes, MaxPendingInvokesPerSession int
	// OnAttributeChanged, when set, is told about attribute changes of application endpoints,
	// on the loop: it must not block, but it may call Do and what uses it (Add, bridge methods).
	OnAttributeChanged func(endpoint.Change)
}

// Node is a Matter device.
type Node struct {
	cfg        Config
	ex         *exchange.Manager
	sm         *session.Manager
	disp       *securechannel.Dispatcher
	fabrics    *fabric.Table
	acl        *access.Table
	root       *root.Root
	server     *im.Server
	events     *im.EventStore
	caseResp   *securechannel.CASEResponder
	resumption *securechannel.StoreResumption
	params     securechannel.SessionParameters
	verifier   securechannel.PasscodeVerifier
	endpoints  map[uint16][]im.Cluster
	apps       map[uint16]App
	loop       bool          // Config.Post was given
	running    atomic.Uint64 // the goroutine running node code now (Do from the loop runs inline)
	caseN      atomic.Int32  // active CASE sessions after the last loop turn (CASESessions)

	// commissioning window (5.4.2)
	pase        *securechannel.Responder
	window      bool
	windowMode  uint8
	windowDisc  uint16
	windowVer   securechannel.PasscodeVerifier
	windowTimer clock.Timer
	failures    int // failed PASE attempts in this window (5.5.1, CM100)
	advertised  map[[2]uint64]bool
}

// New loads the node's state from cfg.Store and builds the stack; Bind attaches a transport.
func New(cfg Config) (*Node, error) {
	if cfg.Store == nil || cfg.Clock == nil {
		return nil, errors.New("node: Store and Clock are required")
	}
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	n := &Node{loop: cfg.Post != nil, endpoints: map[uint16][]im.Cluster{}, apps: map[uint16]App{}, advertised: map[[2]uint64]bool{}}
	if post := cfg.Post; n.loop {
		cfg.Post = func(f func()) { post(func() { defer n.enter()(); f() }) }
	} else {
		cfg.Post = func(f func()) { f() }
	}
	if cfg.Advertiser == nil {
		cfg.Advertiser = NopAdvertiser{}
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	var err error
	if cfg.WindowTimeout, err = windowTimeout(cfg.WindowTimeout); err != nil {
		return nil, err
	}
	if cfg.InvokeTimeout < 0 || cfg.MaxPendingInvokes < 0 || cfg.MaxPendingInvokesPerSession < 0 {
		return nil, errors.New("node: negative invoke limit") // every invoke would be BUSY
	}
	if cfg.Iterations == 0 {
		cfg.Iterations = 1000
	}
	if cfg.Salt == nil {
		cfg.Salt = make([]byte, securechannel.MaxSaltSize)
		if _, err := io.ReadFull(cfg.Rand, cfg.Salt); err != nil {
			return nil, err
		}
	}
	v, err := securechannel.NewPasscodeVerifier(cfg.Passcode, cfg.Iterations, cfg.Salt)
	if err != nil {
		return nil, err
	}
	n.cfg, n.verifier = cfg, v
	n.params = securechannel.DefaultSessionParameters()
	n.params.DataModelRevision = dm.Some[uint16](root.DataModelRevision)
	n.params.InteractionModelRevision = dm.Some[uint16](im.Revision)
	n.params.SpecificationVersion = dm.Some[uint32](root.SpecificationVersion)
	n.params.MaxPathsPerInvoke = dm.Some[uint16](im.MaxPathsPerInvoke)

	// Waiting invokes hold exchanges: leave room for BUSY answers and reads.
	n.ex = exchange.NewManager(exchange.Config{Clock: cfg.Clock, Post: cfg.Post, Rand: cfg.Rand,
		MaxExchanges:  max(exchange.DefaultMaxExchanges, 2*cfg.MaxPendingInvokes),
		MaxPerSession: max(exchange.DefaultMaxPerSession, 2*cfg.MaxPendingInvokesPerSession)})
	if n.sm, err = session.NewManager(session.Config{Clock: cfg.Clock, Exchanges: n.ex, Rand: cfg.Rand}); err != nil {
		return nil, err
	}
	n.disp = securechannel.NewDispatcher(n.ex)
	if n.fabrics, err = fabric.New(fabric.Config{Store: cfg.Store, BuildTime: cfg.BuildTime}); err != nil {
		return nil, err
	}
	if n.acl, err = access.NewTable(access.Config{Store: cfg.Store, DeviceTypes: n.hasDeviceType}); err != nil {
		return nil, err
	}
	n.resumption = securechannel.NewStoreResumption(cfg.Store, 0)
	if n.events, err = im.NewEventStore(im.EventStoreConfig{Clock: cfg.Clock, Store: cfg.Store}); err != nil {
		return nil, err
	}
	n.root, err = root.New(root.Config{Fabrics: n.fabrics, ACL: n.acl, Sessions: n.sm, Clock: cfg.Clock, Post: cfg.Post,
		Store: cfg.Store, Rand: cfg.Rand, Info: cfg.Info, Att: cfg.Att, Window: (*windowControl)(n), Interface: cfg.Interface, NetworkInterfaces: cfg.NetworkInterfaces, Parts: n.parts,
		Events: n.events})
	if err != nil {
		return nil, err
	}
	n.root.OnFabricsChanged = n.advertiseOperational
	n.fabrics.OnRemove(n.fabricRemoved)
	n.root.OnFailSafeExpired = n.failSafeExpired
	n.root.OnCommissioned = func(f *fabric.Fabric) {
		n.cfg.Logf("commissioned: fabric %d, node %016X, compressed fabric %016X", f.Index(), f.NodeID(), f.CompressedID())
	}
	n.endpoints[0] = n.root.Clusters()
	n.server = im.NewServer(im.Config{Exchanges: n.ex, Clock: cfg.Clock, Post: cfg.Post, Model: n,
		Access:        n.acl.Check,
		PendingFabric: n.pendingFabric,
		Events:        n.events,
		Rand:          cfg.Rand,
		Fabrics:       func() int { return n.fabrics.Len() },
		InvokeTimeout: cfg.InvokeTimeout, MaxPendingInvokes: cfg.MaxPendingInvokes, MaxPendingInvokesPerSession: cfg.MaxPendingInvokesPerSession,
		OnError: func(err error) { n.cfg.Logf("interaction model: %v", err) }})
	// Subscriptions end with their session or fabric.
	n.sm.OnClose(n.server.SessionClosed)
	n.fabrics.OnRemove(func(f *fabric.Fabric) {
		n.server.FabricRemoved(f.Index())
		n.events.FabricRemoved(f.Index()) // its fabric-sensitive events go with it
	})
	n.caseResp, err = securechannel.NewCASEResponder(securechannel.CASEResponderConfig{Sessions: n.sm, Dispatcher: n.disp,
		Clock: cfg.Clock, Post: cfg.Post, Fabrics: n.fabrics, Resumption: n.resumption, Params: n.params,
		OnEstablished: func(e securechannel.Established) {
			n.cfg.Logf("CASE established: fabric %d, peer node %016X, resumed %v", e.Session.FabricIndex(), e.Session.PeerNode(), e.Resumed)
		},
		OnFailure: func(err error) { n.cfg.Logf("CASE attempt failed: %v", err) }})
	if err != nil {
		return nil, err
	}
	n.advertiseOperational()
	if n.fabrics.Len() == 0 {
		if err := n.openWindow(1, cfg.WindowTimeout, n.verifier, cfg.Discriminator); err != nil {
			return nil, err
		}
	}
	n.root.StartUp() // 11.1.6.1: the first event after boot
	return n, nil
}

// Bind sets the transport; the caller delivers its packets to Receive on the loop.
func (n *Node) Bind(c transport.Conn) { n.sm.Bind(c) }

// Receive handles one datagram (a transport.Handler, called on the loop).
func (n *Node) Receive(p transport.Packet) {
	if n.loop {
		defer n.enter()()
	}
	n.sm.Receive(p)
}

// Fabrics returns the fabric table.
func (n *Node) Fabrics() *fabric.Table { return n.fabrics }

// RemoveFabric removes a fabric as the RemoveFabric command does (11.18.6.12): the Leave
// event (11.1.6.3), its ACL entries, group keys, scenes, events, sessions and subscriptions;
// an unknown index is fabric.ErrNotFound. After the last fabric no window opens (as
// connectedhomeip); OpenCommissioningWindow opens one. Waits for the loop, like Add.
func (n *Node) RemoveFabric(index uint8) error {
	return n.Do(func() error { return n.root.RemoveFabric(index) })
}

// Sessions returns the session manager.
func (n *Node) Sessions() *session.Manager { return n.sm }

// CASESessions returns how many CASE sessions were active after the loop's last turn; it
// never waits, so any goroutine (also the application's own loop code, or after Close) may call it.
// Without a loop it counts at once, so only from the goroutine that runs the node.
func (n *Node) CASESessions() int {
	if !n.loop {
		return n.sm.Count(session.CASE)
	}
	return int(n.caseN.Load())
}

// Root returns the endpoint 0 clusters.
func (n *Node) Root() *root.Root { return n.root }

// Events returns the event store, for application cluster events.
func (n *Node) Events() *im.EventStore { return n.events }

// PendingInvokes returns the commands waiting for the application (deferred responses).
func (n *Node) PendingInvokes() int { return n.server.PendingInvokes() }

// Exchanges returns the number of open exchanges.
func (n *Node) Exchanges() int { return n.ex.Count() }

// MarkDirty tells subscribers that attribute data under p changed (wildcards allowed).
func (n *Node) MarkDirty(p im.AttributePath) { n.server.MarkDirty(p) }

// CheckVersions reports clusters whose data version moved; call it after changing
// attributes outside a request (the server checks after each request itself).
func (n *Node) CheckVersions() { n.server.CheckVersions() }

// AddEndpoint adds an application endpoint (1 and up) with its cluster servers.
func (n *Node) AddEndpoint(id uint16, clusters ...im.Cluster) error {
	if id == 0 || id == 0xFFFF || n.endpoints[id] != nil {
		return fmt.Errorf("node: endpoint %d not available", id)
	}
	n.endpoints[id] = clusters
	return nil
}

// Env returns the environment for the cluster servers of application endpoint id
// (provisional API); safe from any goroutine.
func (n *Node) Env(id uint16) *endpoint.Env {
	env := &endpoint.Env{Endpoint: id, Clock: n.cfg.Clock, Store: n.cfg.Store, Rand: n.cfg.Rand,
		Logf: n.cfg.Logf, Changed: n.attributeChanged, Events: n.events}
	if n.loop {
		env.Post = n.cfg.Post
	}
	return env
}

// App is an application endpoint: an endpoint.Endpoint, or a composition of its own
// (the bridge's Aggregator and bridged devices). Its clusters come in ascending ID order.
type App interface {
	Clusters() []im.Cluster
	Stop()
	HasDeviceType(dt uint32) bool
}

// typed is an App that names its device types (DT of the commissionable advertisement).
type typed interface{ DeviceTypes() []endpoint.DeviceType }

// Do runs f on the loop and waits for it (f itself may call Attach, Detach and
// ConfigurationChanged). On the loop (a callback of the node) and without a loop f runs here.
func (n *Node) Do(f func() error) error {
	if !n.loop || n.onLoop() {
		return f()
	}
	done := make(chan error, 1)
	n.cfg.Post(func() { done <- f() })
	return <-done
}

// Add adds an application endpoint composed with the endpoint package (provisional
// API). It posts to the loop and waits; on the loop it runs at once (see Do).
func (n *Node) Add(e *endpoint.Endpoint) error {
	return n.Do(func() error { return n.Attach(e.ID, e) })
}

// Remove stops an application endpoint, deletes its stored state (attributes,
// scene tables) so a reused ID starts clean, and updates PartsList; an error deleting
// the state leaves the endpoint removed. Like Add, it waits for the loop. Application servers log no events, so none are dropped.
func (n *Node) Remove(id uint16) error {
	return n.Do(func() error { return n.Detach(id) })
}

// Attach adds application endpoint id and reports PartsList; on the loop only.
func (n *Node) Attach(id uint16, a App) error {
	if err := n.AddEndpoint(id, a.Clusters()...); err != nil {
		return err
	}
	n.apps[id] = a
	n.partsChanged()
	// Wildcard subscription paths now expand to the endpoint: report all of it.
	n.server.MarkDirty(im.AttributePath{Endpoint: dm.Some(id)})
	if n.window {
		n.advertiseCommissionable() // DT now names the device
	}
	return nil
}

// Detach is Remove on the loop.
func (n *Node) Detach(id uint16) error {
	e, ok := n.apps[id]
	if !ok {
		return fmt.Errorf("node: no application endpoint %d", id)
	}
	e.Stop()
	delete(n.apps, id)
	delete(n.endpoints, id)
	n.partsChanged()
	// Subscriptions with a concrete path into the endpoint report its status next
	// (UNSUPPORTED_ENDPOINT); wildcard ones no longer expand to it.
	n.server.MarkDirty(im.AttributePath{Endpoint: dm.Some(id)})
	// The endpoint is gone even when its stored state cannot be deleted.
	return DeleteState(n.cfg.Store, id)
}

// DeleteState deletes what endpoint id stored (attributes, scene tables).
func DeleteState(s storage.Store, id uint16) error {
	keys, err := s.Keys()
	if err != nil {
		return err
	}
	for _, k := range keys {
		if strings.HasPrefix(k, endpoint.AttrPrefix(id)) || strings.HasPrefix(k, endpoint.ScenePrefix(id)) {
			if err := s.Delete(k); err != nil {
				return err
			}
		}
	}
	return nil
}

// ConfigurationChanged increases ConfigurationVersion (9.2.11); on the loop only, so it
// is reported with the change that caused it.
func (n *Node) ConfigurationChanged() error {
	if err := n.root.ConfigurationChanged(); err != nil {
		return err
	}
	n.server.CheckVersions()
	return nil
}

// Store returns the node's store.
func (n *Node) Store() storage.Store { return n.cfg.Store }

// partsChanged reports endpoint 0's PartsList (9.5.6.4) through the change hook.
func (n *Node) partsChanged() {
	n.root.PartsChanged()
	n.attributeChanged(endpoint.Change{Endpoint: 0, Cluster: desc.ID, Attribute: uint32(desc.AttributePartsList)})
}

// attributeChanged hands a change of an application server to the report engine (8.5);
// a Quiet change (a countdown, a fade step) bumps the data version but is not reported.
func (n *Node) attributeChanged(c endpoint.Change) {
	if !c.Quiet {
		n.server.MarkDirty(im.AttributePath{Endpoint: dm.Some(c.Endpoint), Cluster: dm.Some(c.Cluster), Attribute: dm.Some(c.Attribute)})
	}
	if n.cfg.OnAttributeChanged != nil {
		n.cfg.OnAttributeChanged(c)
	}
}

// fabricRemoved drops fabric-scoped state of application clusters (scene tables).
func (n *Node) fabricRemoved(f *fabric.Fabric) {
	for _, e := range n.apps {
		for _, c := range e.Clusters() {
			if r, ok := c.(interface{ RemoveFabric(uint8) }); ok {
				r.RemoveFabric(f.Index())
			}
		}
	}
}

// Endpoints is im.DataModel: endpoint IDs in ascending order.
func (n *Node) Endpoints() []uint16 {
	out := make([]uint16, 0, len(n.endpoints))
	for e := range n.endpoints {
		out = append(out, e)
	}
	slices.Sort(out)
	return out
}

// Clusters is im.DataModel.
func (n *Node) Clusters(endpoint uint16) []im.Cluster { return n.endpoints[endpoint] }

func (n *Node) parts() []uint16 { return n.Endpoints()[1:] }

func (n *Node) hasDeviceType(ep uint16, dt uint32) bool {
	if e, ok := n.apps[ep]; ok {
		return e.HasDeviceType(dt)
	}
	return ep == 0 && dt == root.RootNodeDeviceType
}

func (n *Node) pendingFabric() uint8 {
	if f := n.fabrics.Pending(); f != nil {
		return f.Index()
	}
	return 0
}

// advertiseOperational keeps one operational record per fabric (4.3.2), including a pending one.
func (n *Node) advertiseOperational() {
	want := map[[2]uint64]bool{}
	for _, f := range n.fabrics.All() {
		want[[2]uint64{f.CompressedID(), f.NodeID()}] = true
	}
	for k := range n.advertised {
		if !want[k] {
			n.cfg.Advertiser.StopOperational(k[0], k[1])
			delete(n.advertised, k)
		}
	}
	for k := range want {
		if !n.advertised[k] {
			if err := n.cfg.Advertiser.Operational(k[0], k[1]); err != nil {
				n.cfg.Logf("operational advertisement: %v", err)
			}
			n.advertised[k] = true
		}
	}
}

// failSafeExpired reopens PASE if the window is still open (a failed commissioning attempt).
func (n *Node) failSafeExpired() {
	n.cfg.Logf("fail-safe expired: commissioning state reverted")
	n.server.CheckVersions()
	if n.window && n.pase == nil {
		if err := n.startPASE(); err != nil {
			n.cfg.Logf("PASE not restarted: %v", err)
		}
	}
}

// Close stops the application endpoints (timers, outputs, pending writes flushed),
// records the ShutDown event and sends it to subscribers at once (11.1.6.2, best
// effort), ends the subscriptions, closes the sessions with CloseSession, stops the
// responders and closes the window; the transport is the caller's.
func (n *Node) Close() {
	for _, e := range n.apps {
		e.Stop()
	}
	n.root.ShutDown()
	n.server.ReportNow()
	n.server.CloseSubscriptions()
	n.server.CancelInvokes()
	// CloseSession (4.11.1.4) on every session: a controller then opens a new one for its next
	// request instead of timing it out on a session this node forgets at restart. The ShutDown
	// report gets no MRP retransmission after it (best effort, 11.1.6.2).
	for _, s := range n.sm.Active(0) {
		if err := securechannel.CloseSession(n.ex, s); err != nil {
			n.cfg.Logf("close session %d: %v", s.LocalSessionID(), err)
		}
	}
	n.closeWindow()
	n.caseResp.Close()
	n.caseN.Store(0)
}

// closeWindow closes the commissioning window and stops PASE (5.4.2).
func (n *Node) closeWindow() {
	if !n.window {
		return
	}
	n.window = false
	if n.windowTimer != nil {
		n.windowTimer.Stop()
		n.windowTimer = nil
	}
	if n.pase != nil {
		n.pase.Close()
		n.pase = nil
	}
	n.cfg.Advertiser.StopCommissionable()
	n.root.WindowClosed()
	n.cfg.Logf("commissioning window closed")
}

// windowControl adapts the node to root.Window.
type windowControl Node

func (w *windowControl) OpenBasic(timeout time.Duration) error {
	n := (*Node)(w)
	return n.openWindow(1, timeout, n.verifier, n.cfg.Discriminator)
}

func (w *windowControl) OpenEnhanced(timeout time.Duration, v securechannel.PasscodeVerifier, discriminator uint16) error {
	return (*Node)(w).openWindow(2, timeout, v, discriminator)
}

func (w *windowControl) Close()       { (*Node)(w).closeWindow() }
func (w *windowControl) IsOpen() bool { return w.window }
