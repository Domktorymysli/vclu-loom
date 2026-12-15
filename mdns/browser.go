package mdns

import (
	"cmp"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
)

// Continuous querying (RFC 6762 5.2) and the cache bound.
const (
	firstQueryMin = 20 * time.Millisecond
	firstQueryMax = 120 * time.Millisecond
	queryStart    = time.Second
	queryMax      = time.Hour
	resolveDelay  = 20 * time.Millisecond
	maxCache      = 2048 // records
	maxPerName    = 256  // records at one name, e.g. instances of one service
	maxQuestions  = 32   // per query packet
)

// BrowserConfig configures a Browser.
type BrowserConfig struct {
	Network Network
	Clock   clock.Clock // default clock.Real()
	Rand    io.Reader   // query jitter; default crypto/rand
	// OnChange is called, without locks held, after received records changed the cache.
	OnChange func()
}

// Browser finds and resolves DNS-SD services: it queries, caches answers by
// TTL (RFC 6762 10) and follows PTR to SRV, TXT and addresses.
type Browser struct {
	mu       sync.Mutex
	cfg      BrowserConfig
	conn     Conn
	ifaces   []Interface
	entries  map[string]*cached            // interface + record key
	byName   map[string]map[string]*cached // name key -> entries at that name
	swept    time.Time
	seq      uint64
	rel      map[string]bool // relevant names, rebuilt when relDirty
	relDirty bool
	queries  []*query
	resolveT clock.Timer
	closed   bool
}

type cached struct {
	rec      Record
	key      string
	seq      uint64 // arrival order
	iface    int
	received time.Time
	expires  time.Time
}

type query struct {
	q        Question
	interval time.Duration
	timer    clock.Timer
	first    bool
	stopped  bool
}

// ServiceInstance is a resolved service instance.
type ServiceInstance struct {
	Name  Name // full instance name
	Host  Name
	Port  uint16
	TXT   []string
	Addrs []netip.Addr // link-local IPv6 addresses carry the interface as zone
	Iface int
}

// Label returns the instance label, the first label of the name.
func (s ServiceInstance) Label() string {
	if len(s.Name) == 0 {
		return ""
	}
	return s.Name[0]
}

// NewBrowser starts listening on the network's interfaces.
func NewBrowser(cfg BrowserConfig) (*Browser, error) {
	if cfg.Clock == nil {
		cfg.Clock = clock.Real()
	}
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	b := &Browser{cfg: cfg, entries: map[string]*cached{}, byName: map[string]map[string]*cached{}}
	ifaces, err := cfg.Network.Interfaces()
	if err != nil {
		return nil, err
	}
	b.ifaces = ifaces
	conn, err := cfg.Network.Listen(b.receive)
	if err != nil {
		return nil, err
	}
	b.conn = conn
	return b, nil
}

// Browse queries for instances of a service type or subtype, e.g.
// _L840._sub._matterc._udp.local, until stop is called.
func (b *Browser) Browse(service Name) (stop func()) {
	return b.start(Question{Name: service, Type: TypePTR, Class: ClassIN})
}

// Lookup queries for one instance's SRV and TXT until stop is called; the
// recommended way to find an operational node (spec 4.3.2.8).
func (b *Browser) Lookup(instance Name) (stop func()) {
	s1 := b.start(Question{Name: instance, Type: TypeSRV, Class: ClassIN})
	s2 := b.start(Question{Name: instance, Type: TypeTXT, Class: ClassIN})
	return func() { s1(); s2() }
}

func (b *Browser) start(q Question) func() {
	b.mu.Lock()
	defer b.mu.Unlock()
	qr := &query{q: q, interval: queryStart, first: true}
	if b.closed {
		return func() {}
	}
	b.queries = append(b.queries, qr)
	b.relDirty = true
	qr.timer = b.cfg.Clock.AfterFunc(jitter(b.cfg.Rand, firstQueryMin, firstQueryMax), func() { b.fire(qr) })
	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		qr.stopped = true
		if qr.timer != nil {
			qr.timer.Stop()
		}
		b.queries = slices.DeleteFunc(b.queries, func(x *query) bool { return x == qr })
		b.relDirty = true
	}
}

// fire sends a query, then again after 1 s, 2 s, 4 s ... up to an hour (RFC 6762 5.2).
// The first asks for a unicast reply (RFC 6762 5.4).
func (b *Browser) fire(qr *query) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || qr.stopped {
		return
	}
	q := qr.q
	q.Unicast = qr.first
	qr.first = false
	qs := append([]Question{q}, b.missing()...)
	b.sendQuery(qs)
	qr.timer = b.cfg.Clock.AfterFunc(qr.interval, func() { b.fire(qr) })
	qr.interval = min(2*qr.interval, queryMax)
}

// missing returns the questions that would complete what browsing found:
// SRV and TXT of known instances, addresses of known targets.
func (b *Browser) missing() []Question {
	now := b.cfg.Clock.Now()
	var qs []Question
	seen := map[string]bool{}
	add := func(n Name, t uint16) {
		k := n.key() + string(rune(t))
		if !seen[k] && !b.has(now, n, t) {
			seen[k] = true
			qs = append(qs, Question{Name: n, Type: t, Class: ClassIN})
		}
	}
	for _, inst := range b.instanceNames(now) {
		add(inst, TypeSRV)
		add(inst, TypeTXT)
		for _, c := range b.byName[inst.key()] {
			if s, ok := c.rec.Data.(SRV); ok && c.expires.After(now) && !b.has(now, s.Target, TypeAAAA) && !b.has(now, s.Target, TypeA) {
				add(s.Target, TypeAAAA)
			}
		}
	}
	return qs
}

// instanceNames are the instances of active browses and lookups.
func (b *Browser) instanceNames(now time.Time) []Name {
	var out []Name
	seen := map[string]bool{}
	for _, qr := range b.queries {
		if qr.q.Type != TypePTR {
			if k := qr.q.Name.key(); !seen[k] {
				seen[k] = true
				out = append(out, qr.q.Name)
			}
			continue
		}
		for _, c := range inOrder(b.byName[qr.q.Name.key()]) {
			if p, ok := c.rec.Data.(PTR); ok && c.expires.After(now) && !seen[p.Target.key()] {
				seen[p.Target.key()] = true
				out = append(out, p.Target)
			}
		}
	}
	return out
}

func (b *Browser) has(now time.Time, n Name, t uint16) bool {
	for _, c := range b.byName[n.key()] {
		if c.rec.Type() == t && c.expires.After(now) {
			return true
		}
	}
	return false
}

// sendQuery multicasts the questions that fit one packet on every interface,
// with cached answers that have more than half their TTL left as known
// answers while they fit (RFC 6762 7.1).
func (b *Browser) sendQuery(qs []Question) {
	now := b.cfg.Clock.Now()
	qs = qs[:min(len(qs), maxQuestions)]
	for len(qs) > 1 {
		if data, err := (&Message{Questions: qs}).Pack(); err == nil && len(data) <= maxPacket {
			break
		}
		qs = qs[:len(qs)/2]
	}
	for _, ifc := range b.ifaces {
		m := &Message{Questions: qs}
		for _, q := range qs {
			for _, c := range b.byName[q.Name.key()] {
				if c.iface != ifc.Index || c.expires.Sub(now) <= time.Duration(c.rec.TTL)*time.Second/2 || !matches(q, c.rec) {
					continue
				}
				r := c.rec
				r.TTL = uint32(c.expires.Sub(now) / time.Second)
				m.Answers = append(m.Answers, r)
				if data, err := m.Pack(); err != nil || len(data) > maxPacket {
					m.Answers = m.Answers[:len(m.Answers)-1]
				}
			}
		}
		if data, err := m.Pack(); err == nil {
			_ = b.conn.Multicast(ifc.Index, data)
		}
	}
}

// resolveSoon sends the missing questions shortly after new records arrive.
func (b *Browser) resolveSoon() {
	if b.resolveT != nil || len(b.queries) == 0 {
		return
	}
	b.resolveT = b.cfg.Clock.AfterFunc(resolveDelay, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.resolveT = nil
		if qs := b.missing(); len(qs) > 0 && !b.closed {
			b.sendQuery(qs)
		}
	})
}

func (b *Browser) browsed(n Name) bool {
	return slices.ContainsFunc(b.queries, func(q *query) bool { return q.q.Type == TypePTR && q.q.Name.Equal(n) })
}

func (b *Browser) onLink(p Packet) bool {
	for _, ifc := range b.ifaces {
		if ifc.Index == p.Iface {
			return onLink(ifc, p.From.Addr())
		}
	}
	return false
}

// typeRank orders a response's records so PTRs make their targets relevant
// before SRVs, and SRVs their hosts before addresses; other types are not cached.
func typeRank(t uint16) int {
	switch t {
	case TypePTR:
		return 0
	case TypeSRV, TypeTXT:
		return 1
	case TypeA, TypeAAAA:
		return 2
	}
	return -1
}

// relevant are the names we cache records for: browsed and looked-up names,
// their instances, and those instances' hosts.
func (b *Browser) relevant(now time.Time) map[string]bool {
	rel := map[string]bool{}
	for _, qr := range b.queries {
		rel[qr.q.Name.key()] = true
	}
	for _, inst := range b.instanceNames(now) {
		rel[inst.key()] = true
		for _, c := range b.byName[inst.key()] {
			if s, ok := c.rec.Data.(SRV); ok && c.expires.After(now) {
				rel[s.Target.key()] = true
			}
		}
	}
	return rel
}

func (b *Browser) receive(p Packet) {
	m, err := Parse(p.Data)
	if err != nil || !m.Response || p.From.Port() != Port {
		return // RFC 6762 6: responses come from port 5353
	}
	b.mu.Lock()
	if b.closed || !b.onLink(p) {
		b.mu.Unlock()
		return
	}
	now := b.cfg.Clock.Now()
	if b.rel == nil || b.relDirty {
		b.rel, b.relDirty = b.relevant(now), false
	}
	rel := b.rel
	recs := slices.DeleteFunc(append(slices.Clone(m.Answers), m.Additionals...), func(r Record) bool {
		return r.Class != ClassIN || typeRank(r.Type()) < 0
	})
	slices.SortStableFunc(recs, func(a, c Record) int { return typeRank(a.Type()) - typeRank(c.Type()) })
	changed := false
	for _, r := range recs {
		// Names cached earlier stay updatable (goodbyes after a browse stopped).
		if nk := r.Name.key(); (!rel[nk] && b.byName[nk] == nil) || !b.store(r, p.Iface, now) {
			continue
		}
		changed = true
		// New names become relevant here; removals rebuild the set (relDirty).
		switch d := r.Data.(type) {
		case PTR:
			if b.browsed(r.Name) {
				rel[d.Target.key()] = true
			}
		case SRV:
			rel[d.Target.key()] = true
		}
	}
	if changed {
		b.resolveSoon()
	}
	b.mu.Unlock()
	if changed && b.cfg.OnChange != nil {
		b.cfg.OnChange()
	}
}

// store caches r: TTL 0 expires in a second (RFC 6762 10.1); cache-flush
// expires older records of the set in a second (RFC 6762 10.2). A full name or
// cache refuses new records rather than evict live ones.
func (b *Browser) store(r Record, iface int, now time.Time) bool {
	expires := now.Add(time.Duration(r.TTL) * time.Second)
	if r.TTL == 0 {
		expires = now.Add(time.Second)
	}
	nk := r.Name.key()
	if r.CacheFlush {
		for _, c := range b.byName[nk] {
			if c.iface == iface && c.rec.Type() == r.Type() &&
				now.Sub(c.received) > time.Second && c.expires.After(now.Add(time.Second)) {
				c.expires = now.Add(time.Second)
			}
		}
	}
	r.CacheFlush = false
	rk := recordKey(r)
	k := strconv.Itoa(iface) + "/" + rk
	if c := b.entries[k]; c != nil {
		changed := r.TTL == 0 || !c.expires.After(now)
		c.rec, c.received, c.expires = r, now, expires
		return changed
	}
	if r.TTL == 0 {
		return false
	}
	if len(b.byName[nk]) >= maxPerName {
		b.sweep(now, b.byName[nk])
	}
	if len(b.entries) >= maxCache && now.Sub(b.swept) >= time.Second {
		b.swept = now
		b.sweep(now, b.entries)
	}
	if len(b.byName[nk]) >= maxPerName || len(b.entries) >= maxCache {
		return false
	}
	b.seq++
	c := &cached{rec: r, key: k, seq: b.seq, iface: iface, received: now, expires: expires}
	b.entries[k] = c
	if b.byName[nk] == nil {
		b.byName[nk] = map[string]*cached{}
	}
	b.byName[nk][k] = c
	return true
}

// inOrder returns the entries of set by arrival.
func inOrder(set map[string]*cached) []*cached {
	out := make([]*cached, 0, len(set))
	for _, c := range set {
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b *cached) int { return cmp.Compare(a.seq, b.seq) })
	return out
}

// sweep drops the expired entries among set.
func (b *Browser) sweep(now time.Time, set map[string]*cached) {
	var dead []*cached
	for _, c := range set {
		if !c.expires.After(now) {
			dead = append(dead, c)
		}
	}
	if len(dead) > 0 {
		b.relDirty = true
	}
	for _, c := range dead {
		delete(b.entries, c.key)
		nk := c.rec.Name.key()
		delete(b.byName[nk], c.key)
		if len(b.byName[nk]) == 0 {
			delete(b.byName, nk)
		}
	}
}

// Instances returns the resolved instances of a browsed name: those with an SRV.
func (b *Browser) Instances(service Name) []ServiceInstance {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.cfg.Clock.Now()
	var out []ServiceInstance
	for _, c := range inOrder(b.byName[service.key()]) {
		p, ok := c.rec.Data.(PTR)
		if !ok || !c.expires.After(now) {
			continue
		}
		if slices.ContainsFunc(out, func(s ServiceInstance) bool { return s.Name.Equal(p.Target) }) {
			continue
		}
		if s, ok := b.resolve(now, p.Target); ok {
			out = append(out, s)
		}
	}
	return out
}

// Resolve returns what the cache holds for an instance; false without an SRV.
func (b *Browser) Resolve(instance Name) (ServiceInstance, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.resolve(b.cfg.Clock.Now(), instance)
}

func (b *Browser) resolve(now time.Time, instance Name) (ServiceInstance, bool) {
	s := ServiceInstance{Name: instance}
	found := false
	for _, c := range inOrder(b.byName[instance.key()]) {
		if !c.expires.After(now) {
			continue
		}
		switch d := c.rec.Data.(type) {
		case SRV:
			s.Host, s.Port, s.Iface, found = d.Target, d.Port, c.iface, true
		case TXT:
			s.TXT = d.Strings
		}
	}
	if !found {
		return s, false
	}
	zone := ""
	for _, ifc := range b.ifaces {
		if ifc.Index == s.Iface {
			zone = ifc.Name
		}
	}
	for _, c := range inOrder(b.byName[s.Host.key()]) {
		if !c.expires.After(now) || c.iface != s.Iface {
			continue
		}
		var a netip.Addr
		switch d := c.rec.Data.(type) {
		case AAAA:
			a = d.Addr
			if a.IsLinkLocalUnicast() && zone != "" {
				a = a.WithZone(zone)
			}
		case A:
			a = d.Addr
		default:
			continue
		}
		if !slices.Contains(s.Addrs, a) {
			s.Addrs = append(s.Addrs, a)
		}
	}
	return s, true
}

// InterfacesChanged rereads the interfaces and joins new ones.
func (b *Browser) InterfacesChanged() error {
	ifaces, err := b.cfg.Network.Interfaces()
	if err != nil {
		return err
	}
	if rf, ok := b.conn.(refresher); ok {
		rf.Refresh(ifaces)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ifaces = ifaces
	return nil
}

// Close stops all queries.
func (b *Browser) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	for _, qr := range b.queries {
		if qr.timer != nil {
			qr.timer.Stop()
		}
	}
	if b.resolveT != nil {
		b.resolveT.Stop()
	}
	b.mu.Unlock()
	return b.conn.Close()
}

// Operational reads an operational instance: its fabric, node and TXT keys.
func (s ServiceInstance) Operational() (compressedFabricID, nodeID uint64, txt CommonTXT, err error) {
	compressedFabricID, nodeID, err = ParseOperationalInstanceName(s.Label())
	return compressedFabricID, nodeID, ParseOperationalTXT(s.TXT), err
}

// Commissionable reads the TXT keys of a commissionable instance.
func (s ServiceInstance) Commissionable() CommissionableTXT { return ParseCommissionableTXT(s.TXT) }

// jitter returns a random duration in [lo, hi).
func jitter(rnd io.Reader, lo, hi time.Duration) time.Duration {
	var b [8]byte
	if _, err := io.ReadFull(rnd, b[:]); err != nil || hi <= lo {
		return lo
	}
	return lo + time.Duration(binary.BigEndian.Uint64(b[:])%uint64(hi-lo))
}
