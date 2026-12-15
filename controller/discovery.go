package controller

import (
	"io"
	"net/netip"
	"sort"
	"sync"

	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/mdns"
)

// Commissionable is a node in commissioning mode found by DNS-SD (4.3.1).
type Commissionable struct {
	Instance string
	Addrs    []netip.AddrPort
	TXT      mdns.CommissionableTXT
}

// Operational is a resolved operational instance (4.3.2).
type Operational struct {
	Addrs []netip.AddrPort
	TXT   mdns.CommonTXT
}

// Discovery finds nodes; callbacks may come from any goroutine.
type Discovery interface {
	// Commissionable reports nodes advertising under the filter's subtype until stop.
	Commissionable(f mdns.Filter, found func(Commissionable)) (stop func())
	// Operational reports the addresses of a node's operational instance until stop.
	Operational(compressedFabricID, nodeID uint64, found func(Operational)) (stop func())
}

// MDNSDiscovery is Discovery over an mdns.Browser.
type MDNSDiscovery struct {
	b        *mdns.Browser
	mu       sync.Mutex
	watchers map[*watcher]struct{}
}

type watcher struct {
	check func(b *mdns.Browser)
}

// NewMDNSDiscovery browses on network (mdns.NewUDPNetwork for real links).
func NewMDNSDiscovery(network mdns.Network, clk clock.Clock, rnd io.Reader) (*MDNSDiscovery, error) {
	d := &MDNSDiscovery{watchers: map[*watcher]struct{}{}}
	b, err := mdns.NewBrowser(mdns.BrowserConfig{Network: network, Clock: clk, Rand: rnd, OnChange: d.changed})
	if err != nil {
		return nil, err
	}
	d.b = b
	return d, nil
}

// Close stops the browser.
func (d *MDNSDiscovery) Close() error { return d.b.Close() }

func (d *MDNSDiscovery) changed() {
	d.mu.Lock()
	ws := make([]*watcher, 0, len(d.watchers))
	for w := range d.watchers {
		ws = append(ws, w)
	}
	d.mu.Unlock()
	for _, w := range ws {
		w.check(d.b)
	}
}

func (d *MDNSDiscovery) watch(w *watcher, stopBrowse func()) func() {
	d.mu.Lock()
	d.watchers[w] = struct{}{}
	d.mu.Unlock()
	w.check(d.b) // what the cache already holds
	return func() {
		d.mu.Lock()
		delete(d.watchers, w)
		d.mu.Unlock()
		stopBrowse()
	}
}

// addrPorts turns resolved addresses into peers; link-local ones keep their zone.
func addrPorts(addrs []netip.Addr, port uint16) []netip.AddrPort {
	out := make([]netip.AddrPort, 0, len(addrs))
	for _, a := range addrs {
		if !a.Is6() || !a.IsLinkLocalUnicast() {
			a = a.WithZone("")
		}
		out = append(out, netip.AddrPortFrom(a.Unmap(), port))
	}
	return preferred(out)
}

// preferred orders addresses: routable IPv6, IPv4, then link-local.
func preferred(a []netip.AddrPort) []netip.AddrPort {
	rank := func(p netip.AddrPort) int {
		switch {
		case p.Addr().IsLinkLocalUnicast():
			return 2
		case p.Addr().Is4():
			return 1
		}
		return 0
	}
	sort.SliceStable(a, func(i, j int) bool { return rank(a[i]) < rank(a[j]) })
	return a
}

// Commissionable browses _matterc._udp under the filter's subtype.
func (d *MDNSDiscovery) Commissionable(f mdns.Filter, found func(Commissionable)) func() {
	name, err := mdns.ServiceName(f, mdns.Commissionable)
	if err != nil {
		return func() {}
	}
	seen := map[string]string{}
	var mu sync.Mutex
	w := &watcher{check: func(b *mdns.Browser) {
		for _, in := range b.Instances(name) {
			c := Commissionable{Instance: in.Label(), Addrs: addrPorts(in.Addrs, in.Port), TXT: in.Commissionable()}
			if len(c.Addrs) == 0 {
				continue
			}
			key := c.Instance
			sig := ""
			for _, a := range c.Addrs {
				sig += a.String() + " "
			}
			mu.Lock()
			old, ok := seen[key]
			seen[key] = sig
			mu.Unlock()
			if !ok || old != sig {
				found(c)
			}
		}
	}}
	return d.watch(w, d.b.Browse(name))
}

// Operational looks up <compressed fabric>-<node>._matter._tcp.local.
func (d *MDNSDiscovery) Operational(cfid, nodeID uint64, found func(Operational)) func() {
	inst := mdns.Name{mdns.OperationalInstanceName(cfid, nodeID)}.Append(mdns.OperationalType...).Append(mdns.Local...)
	last := ""
	var mu sync.Mutex
	w := &watcher{check: func(b *mdns.Browser) {
		in, ok := b.Resolve(inst)
		if !ok || len(in.Addrs) == 0 {
			return
		}
		o := Operational{Addrs: addrPorts(in.Addrs, in.Port), TXT: mdns.ParseOperationalTXT(in.TXT)}
		sig := ""
		for _, a := range o.Addrs {
			sig += a.String() + " "
		}
		mu.Lock()
		changed := sig != last
		last = sig
		mu.Unlock()
		if changed {
			found(o)
		}
	}}
	return d.watch(w, d.b.Lookup(inst))
}

// candidate is one place to try PASE (connectedhomeip SetUpCodePairerParameters).
type candidate struct {
	addr          netip.AddrPort
	discriminator uint16
	params        exchange.SessionParams
	hasParams     bool
}

// coalesces: the same peer address (link-local ones on the same interface), discriminator
// and MRP parameters (SetUpCodePairerParameters::CanCoalesceWith).
func (c candidate) coalesces(o candidate) bool {
	return c.addr == o.addr && c.discriminator == o.discriminator && c.hasParams == o.hasParams && c.params == o.params
}

// candidates queues PASE attempts, dropping ones that coalesce with a queued or tried one.
type candidates struct {
	queue []candidate
	seen  []candidate
}

func (q *candidates) add(c candidate) bool {
	for _, s := range q.seen {
		if s.coalesces(c) {
			return false
		}
	}
	q.seen = append(q.seen, c)
	q.queue = append(q.queue, c)
	return true
}

func (q *candidates) next() (candidate, bool) {
	if len(q.queue) == 0 {
		return candidate{}, false
	}
	c := q.queue[0]
	q.queue = q.queue[1:]
	return c, true
}

// candidatesOf turns a discovered node into PASE candidates, one per address.
func candidatesOf(c Commissionable) []candidate {
	var out []candidate
	p, ok := sessionParams(c.TXT.CommonTXT)
	for _, a := range c.Addrs {
		out = append(out, candidate{addr: a, discriminator: c.TXT.LongDiscriminator, params: p, hasParams: ok})
	}
	return out
}

// sessionParams are the MRP parameters a node advertises (4.3.4), defaults filled in.
func sessionParams(t mdns.CommonTXT) (exchange.SessionParams, bool) {
	p := exchange.DefaultSessionParams()
	set := false
	if v, ok := t.SessionIdleInterval.Get(); ok {
		p.IdleInterval, set = v, true
	}
	if v, ok := t.SessionActiveInterval.Get(); ok {
		p.ActiveInterval, set = v, true
	}
	if v, ok := t.SessionActiveThreshold.Get(); ok {
		p.ActiveThreshold, set = v, true
	}
	return p, set
}
