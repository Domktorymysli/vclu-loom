package mdns

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
)

// Record TTLs (RFC 6762 10): host-name records 120 s, others 75 minutes;
// legacy unicast answers at most 10 s (RFC 6762 6.7).
const (
	hostTTL   = 120
	otherTTL  = 4500
	legacyTTL = 10
)

// Probing and announcing (RFC 6762 8.1, 8.3, 9).
const (
	probeInterval   = 250 * time.Millisecond
	probeCount      = 3
	announceGap     = time.Second
	lostProbeDelay  = time.Second
	conflictWindow  = 10 * time.Second
	conflictLimit   = 15
	conflictBackoff = 5 * time.Second
)

// Service is a DNS-SD service instance (RFC 6763 4) in the local domain.
type Service struct {
	Instance string   // instance label
	Type     Name     // service type without the domain, e.g. CommissionableType
	Subtypes []string // subtype labels, e.g. "_L840"
	Port     uint16
	TXT      []string
	// Rename returns a new instance label after a name conflict (RFC 6762 9);
	// nil keeps the name.
	Rename func() string
}

// ResponderConfig configures a Responder.
type ResponderConfig struct {
	Network Network
	Clock   clock.Clock // default clock.Real()
	Rand    io.Reader   // jitter and generated names; default crypto/rand
	// HostName is the host label; empty picks a random one (spec 4.3.1.1).
	HostName string
	// OnConflict is told about a name conflict and the new name, "" when kept.
	// It runs after the responder's lock is released.
	OnConflict func(old, renamed string)
}

// Responder answers mDNS queries for registered services and its host name.
// It probes and announces new names and sends goodbyes on removal.
type Responder struct {
	mu      sync.Mutex
	cfg     ResponderConfig
	conn    Conn
	ifaces  []Interface
	closed  bool
	host    string
	hostSt  probeState
	regs    []*Registration
	timer   clock.Timer // probe tick
	pending map[netip.AddrPort]*pendingQuery
	recent  []time.Time // conflicts, for the rate limit
	pauseTo time.Time
	notify  []func() // OnConflict calls, run after unlocking
	ver     int      // bumped on every change of what we publish
	cache   *pubCache
	lastMC  map[int]map[string]time.Time // per interface: record key -> last multicast
}

// Per-record multicast rate limit (RFC 6762 6): once a second, or every 250 ms
// when defending against a probe.
const (
	multicastGap      = time.Second
	multicastGapProbe = 250 * time.Millisecond
)

// Bounds on what a querier can make us hold (RFC 6762 7.2 aggregation).
const (
	maxPending          = 32  // truncated queries waiting for known answers
	maxKnownAnswers     = 256 // known answers kept per waiting query
	maxPendingQuestions = 64
)

// pubSet is what we answer with on one interface, indexed by name and record key.
type pubSet struct {
	recs   []Record
	keys   []string
	index  map[string]int   // record key -> position
	byName map[string][]int // name key -> positions
}

// pubCache holds the pubSets of the current version and the keys of every
// record we own in any state, for conflict checks.
type pubCache struct {
	ver   int
	byIf  map[int]*pubSet
	ours  map[string]bool
	names map[string]bool // name keys we own
}

type probeState struct {
	probes    int
	announced bool
	notBefore time.Time
}

// Registration is a service added to a Responder.
type Registration struct {
	r     *Responder
	svc   Service
	st    probeState
	gen   int
	gone  bool
	label string // current instance label
	asked string // instance label the caller gave, before conflict renames
}

// pendingQuery is a truncated query waiting for its known answers (RFC 6762 7.2),
// or a delayed reply.
type pendingQuery struct {
	iface     int
	from      netip.AddrPort
	questions []Question
	known     map[string]uint32 // record key -> largest TTL; only records we publish
	probe     bool              // the query carried proposed records
}

// NewResponder starts a responder on the network's interfaces.
func NewResponder(cfg ResponderConfig) (*Responder, error) {
	if cfg.Clock == nil {
		cfg.Clock = clock.Real()
	}
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	r := &Responder{cfg: cfg, host: cfg.HostName, pending: map[netip.AddrPort]*pendingQuery{}}
	if r.host == "" {
		h, err := NewHostName(cfg.Rand)
		if err != nil {
			return nil, err
		}
		r.host = h
	}
	ifaces, err := cfg.Network.Interfaces()
	if err != nil {
		return nil, err
	}
	r.ifaces = ifaces
	conn, err := cfg.Network.Listen(r.receive)
	if err != nil {
		return nil, err
	}
	r.conn = conn
	return r, nil
}

// HostName returns the current host label.
func (r *Responder) HostName() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.host
}

// Add registers s; it is answered for after probing and announced.
func (r *Responder) Add(s Service) (*Registration, error) {
	if err := checkService(s); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, ErrClosed
	}
	reg := &Registration{r: r, svc: cloneService(s), label: s.Instance, asked: s.Instance}
	r.regs = append(r.regs, reg)
	r.touch()
	r.startProbing()
	return reg, nil
}

func checkService(s Service) error {
	n := Name{s.Instance}.Append(s.Type...).Append(Local...)
	if err := n.check(); err != nil {
		return err
	}
	for _, sub := range s.Subtypes {
		if err := (Name{sub, subLabel}.Append(s.Type...).Append(Local...)).check(); err != nil {
			return err
		}
	}
	return (&packer{names: map[string]int{}}).record(Record{Name: n, Data: TXT{Strings: s.TXT}})
}

func cloneService(s Service) Service {
	s.Type = slices.Clone(s.Type)
	s.Subtypes = slices.Clone(s.Subtypes)
	s.TXT = slices.Clone(s.TXT)
	return s
}

// Instance returns the current instance label, changed by conflict renames.
func (g *Registration) Instance() string {
	g.r.mu.Lock()
	defer g.r.mu.Unlock()
	return g.label
}

// Update replaces the service. A new instance or type is probed again (old
// records get a goodbye); otherwise the new records are announced (RFC 6762 8.4).
func (g *Registration) Update(s Service) error {
	if err := checkService(s); err != nil {
		return err
	}
	r := g.r
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || g.gone {
		return ErrClosed
	}
	if s.Instance == g.asked {
		s.Instance = g.label // keep the name a conflict gave
	} else {
		g.asked = s.Instance
	}
	r.touch()
	old := g.svc
	oldRecs := r.serviceRecords(g)
	g.svc = cloneService(s)
	g.gen++
	if s.Instance != old.Instance || !s.Type.Equal(old.Type) {
		g.label = s.Instance
		if g.st.announced {
			r.goodbye(oldRecs)
		}
		g.st = probeState{}
		r.startProbing()
		return nil
	}
	// Shared PTRs no longer published get a goodbye.
	newRecs := r.serviceRecords(g)
	var gone []Record
	for _, o := range oldRecs {
		if o.Type() == TypePTR && !slices.ContainsFunc(newRecs, func(n Record) bool { return sameRecord(o, n) }) {
			gone = append(gone, o)
		}
	}
	if g.st.announced {
		r.goodbye(gone)
		r.announce([]*Registration{g}, false, 2)
	}
	return nil
}

// Remove withdraws the service with a goodbye (RFC 6762 10.1).
func (g *Registration) Remove() {
	r := g.r
	r.mu.Lock()
	defer r.mu.Unlock()
	if g.gone {
		return
	}
	g.gone = true
	r.touch()
	if g.st.announced && !r.closed {
		r.goodbye(r.serviceRecords(g))
	}
	r.regs = slices.DeleteFunc(r.regs, func(x *Registration) bool { return x == g })
}

// refresher is a Conn that opens and closes sockets as interfaces change.
type refresher interface{ Refresh([]Interface) }

// InterfacesChanged rereads the interfaces, joins new ones and announces on
// all of them. WatchInterfaces calls it when the interfaces differ.
func (r *Responder) InterfacesChanged() error {
	ifaces, err := r.cfg.Network.Interfaces()
	if err != nil {
		return err
	}
	if rf, ok := r.conn.(refresher); ok {
		rf.Refresh(ifaces)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ifaces = ifaces
	r.touch()
	if r.hostSt.announced {
		r.announce(r.announcedRegs(), true, 2)
	}
	return nil
}

// WatchInterfaces rereads the interfaces every period and calls
// InterfacesChanged when they differ, until stop is called.
func (r *Responder) WatchInterfaces(every time.Duration) (stop func()) {
	var mu sync.Mutex
	var t clock.Timer
	stopped := false
	var tick func()
	tick = func() {
		ifaces, err := r.cfg.Network.Interfaces()
		r.mu.Lock()
		changed := err == nil && !sameInterfaces(ifaces, r.ifaces)
		closed := r.closed
		r.mu.Unlock()
		if changed {
			_ = r.InterfacesChanged()
		}
		mu.Lock()
		defer mu.Unlock()
		if !stopped && !closed {
			t = r.cfg.Clock.AfterFunc(every, tick)
		}
	}
	mu.Lock()
	t = r.cfg.Clock.AfterFunc(every, tick)
	mu.Unlock()
	return func() {
		mu.Lock()
		defer mu.Unlock()
		stopped = true
		t.Stop()
	}
}

func sameInterfaces(a, b []Interface) bool {
	return slices.EqualFunc(a, b, func(x, y Interface) bool {
		return x.Index == y.Index && x.Name == y.Name && slices.Equal(x.Addrs, y.Addrs) && slices.Equal(x.Prefixes, y.Prefixes)
	})
}

// Close says goodbye for everything announced and stops.
func (r *Responder) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	var recs []Record
	for _, g := range r.announcedRegs() {
		recs = append(recs, r.serviceRecords(g)...)
	}
	if r.hostSt.announced {
		for _, ifc := range r.ifaces {
			r.goodbyeOn(ifc.Index, append(slices.Clone(recs), r.hostRecords(ifc)...))
		}
	} else {
		r.goodbye(recs)
	}
	r.closed = true
	r.touch()
	if r.timer != nil {
		r.timer.Stop()
	}
	r.mu.Unlock()
	return r.conn.Close()
}

func (r *Responder) announcedRegs() []*Registration {
	var out []*Registration
	for _, g := range r.regs {
		if g.st.announced {
			out = append(out, g)
		}
	}
	return out
}

// Names and records.

func (r *Responder) hostName() Name { return Name{r.host}.Append(Local...) }

func (g *Registration) name() Name { return Name{g.label}.Append(g.svc.Type...).Append(Local...) }

func (g *Registration) typeName() Name { return g.svc.Type.Append(Local...) }

// serviceRecords are the records of one service (RFC 6763 4, 7.1, 9; RFC 6762 6.1).
// The enumeration also lists subtype names, as CHIP does.
func (r *Responder) serviceRecords(g *Registration) []Record {
	inst := g.name()
	typ := g.typeName()
	recs := []Record{
		{Name: typ, Class: ClassIN, TTL: otherTTL, Data: PTR{Target: inst}},
		{Name: ServicesName, Class: ClassIN, TTL: otherTTL, Data: PTR{Target: typ}},
	}
	for _, sub := range g.svc.Subtypes {
		subName := Name{sub, subLabel}.Append(typ...)
		recs = append(recs,
			Record{Name: subName, Class: ClassIN, TTL: otherTTL, Data: PTR{Target: inst}},
			Record{Name: ServicesName, Class: ClassIN, TTL: otherTTL, Data: PTR{Target: subName}})
	}
	return append(recs, r.instanceRecords(g)...)
}

// instanceRecords are the unique records of an instance.
func (r *Responder) instanceRecords(g *Registration) []Record {
	inst := g.name()
	return []Record{
		{Name: inst, Class: ClassIN, CacheFlush: true, TTL: hostTTL, Data: SRV{Port: g.svc.Port, Target: r.hostName()}},
		{Name: inst, Class: ClassIN, CacheFlush: true, TTL: otherTTL, Data: TXT{Strings: g.svc.TXT}},
		{Name: inst, Class: ClassIN, CacheFlush: true, TTL: hostTTL, Data: NSEC{Next: inst, Types: []uint16{TypeTXT, TypeSRV}}},
	}
}

// hostRecords are the address records valid on ifc and an NSEC for the rest.
func (r *Responder) hostRecords(ifc Interface) []Record {
	h := r.hostName()
	var recs []Record
	types := map[uint16]bool{}
	for _, a := range ifc.Addrs {
		var d RData
		if a.Unmap().Is4() {
			d = A{Addr: a.Unmap()}
		} else {
			d = AAAA{Addr: a.WithZone("")}
		}
		types[d.Type()] = true
		recs = append(recs, Record{Name: h, Class: ClassIN, CacheFlush: true, TTL: hostTTL, Data: d})
	}
	var nsec []uint16
	for _, t := range []uint16{TypeA, TypeAAAA} {
		if types[t] {
			nsec = append(nsec, t)
		}
	}
	return append(recs, Record{Name: h, Class: ClassIN, CacheFlush: true, TTL: hostTTL, Data: NSEC{Next: h, Types: nsec}})
}

func (r *Responder) iface(index int) (Interface, bool) {
	for _, ifc := range r.ifaces {
		if ifc.Index == index {
			return ifc, true
		}
	}
	return Interface{}, false
}

func (r *Responder) touch() { r.ver++ }

// state returns the published sets and our record keys for the current version.
func (r *Responder) state() *pubCache {
	if r.cache != nil && r.cache.ver == r.ver {
		return r.cache
	}
	c := &pubCache{ver: r.ver, byIf: map[int]*pubSet{}, ours: map[string]bool{}, names: map[string]bool{}}
	var svc []Record
	for _, g := range r.regs {
		for _, rec := range r.serviceRecords(g) {
			c.ours[recordKey(rec)] = true
			if g.st.announced {
				svc = append(svc, rec)
			}
		}
		c.names[g.name().key()] = true
	}
	c.names[r.hostName().key()] = true
	for _, ifc := range r.ifaces {
		host := r.hostRecords(ifc)
		for _, rec := range host {
			c.ours[recordKey(rec)] = true
		}
		ps := &pubSet{index: map[string]int{}, byName: map[string][]int{}}
		if r.hostSt.announced {
			for _, rec := range append(slices.Clone(svc), host...) {
				k := recordKey(rec)
				if _, dup := ps.index[k]; dup {
					continue
				}
				ps.index[k] = len(ps.recs)
				nk := rec.Name.key()
				ps.byName[nk] = append(ps.byName[nk], len(ps.recs))
				ps.recs = append(ps.recs, rec)
				ps.keys = append(ps.keys, k)
			}
		}
		c.byIf[ifc.Index] = ps
	}
	r.cache = c
	return c
}

// published is the record set answered for on interface iface.
func (r *Responder) published(iface int) *pubSet {
	if ps := r.state().byIf[iface]; ps != nil {
		return ps
	}
	return &pubSet{index: map[string]int{}, byName: map[string][]int{}}
}

// recordKey identifies a record by name, type, class and data, ignoring case,
// TTL and the cache-flush bit.
func recordKey(rec Record) string {
	var b [4]byte
	binary.BigEndian.PutUint16(b[:], rec.Type())
	binary.BigEndian.PutUint16(b[2:], rec.Class)
	return rec.Name.key() + "\x00" + string(b[:]) + string(rdataBytes(rec.Data, true))
}

func appendUnique(recs []Record, add ...Record) []Record {
	for _, a := range add {
		if !slices.ContainsFunc(recs, func(x Record) bool { return sameRecord(x, a) }) {
			recs = append(recs, a)
		}
	}
	return recs
}

// Probing (RFC 6762 8.1, 8.2).

// startProbing schedules the probe tick, first after 0-250 ms.
func (r *Responder) startProbing() {
	if r.timer != nil || r.closed {
		return
	}
	d := r.jitter(0, probeInterval)
	if now := r.cfg.Clock.Now(); r.pauseTo.After(now) {
		d += r.pauseTo.Sub(now)
	}
	r.timer = r.cfg.Clock.AfterFunc(d, r.probeTick)
}

// probeTick sends one probe for every name still probing and announces the
// names whose third probe went unanswered.
func (r *Responder) probeTick() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.timer = nil
	if r.closed {
		return
	}
	r.touch()
	now := r.cfg.Clock.Now()
	if r.pauseTo.After(now) {
		r.timer = r.cfg.Clock.AfterFunc(r.pauseTo.Sub(now), r.probeTick)
		return
	}
	var done []*Registration
	hostDone := false
	var probing []*Registration
	hostProbing := false
	if !r.hostSt.announced && !r.hostSt.notBefore.After(now) {
		if r.hostSt.probes == probeCount {
			hostDone = true
			r.hostSt.announced = true
		} else {
			hostProbing = true
			r.hostSt.probes++
		}
	}
	for _, g := range r.regs {
		if g.st.announced || g.st.notBefore.After(now) {
			continue
		}
		if g.st.probes == probeCount {
			if r.hostSt.announced {
				g.st.announced = true
				done = append(done, g)
			}
			continue
		}
		g.st.probes++
		probing = append(probing, g)
	}
	if hostProbing || len(probing) > 0 {
		r.sendProbe(hostProbing, probing)
	}
	if hostDone || len(done) > 0 {
		r.announce(done, hostDone, 2)
	}
	if r.needsProbing() {
		r.timer = r.cfg.Clock.AfterFunc(probeInterval, r.probeTick)
	}
}

func (r *Responder) needsProbing() bool {
	if !r.hostSt.announced {
		return true
	}
	for _, g := range r.regs {
		if !g.st.announced {
			return true
		}
	}
	return false
}

func (r *Responder) sendProbe(host bool, regs []*Registration) {
	for _, ifc := range r.ifaces {
		m := &Message{}
		if host {
			m.Questions = append(m.Questions, Question{Name: r.hostName(), Type: TypeANY, Class: ClassIN, Unicast: true})
			m.Authorities = append(m.Authorities, noFlush(r.hostAddrRecords(ifc))...)
		}
		for _, g := range regs {
			m.Questions = append(m.Questions, Question{Name: g.name(), Type: TypeANY, Class: ClassIN, Unicast: true})
			m.Authorities = append(m.Authorities, noFlush(r.proposed(g))...)
		}
		r.send(ifc.Index, nil, m)
	}
}

// proposed are the records a probe for g claims: SRV and TXT.
func (r *Responder) proposed(g *Registration) []Record { return r.instanceRecords(g)[:2] }

func (r *Responder) hostAddrRecords(ifc Interface) []Record {
	recs := r.hostRecords(ifc)
	return recs[:len(recs)-1]
}

// noFlush clears the cache-flush bit, which probes and legacy answers do not carry (RFC 6762 10.2).
func noFlush(recs []Record) []Record {
	out := slices.Clone(recs)
	for i := range out {
		out[i].CacheFlush = false
	}
	return out
}

// announce sends all records of regs (and the host's) count times, a second apart (RFC 6762 8.3).
func (r *Responder) announce(regs []*Registration, host bool, count int) {
	gens := make([]int, len(regs))
	for i, g := range regs {
		gens[i] = g.gen
	}
	for _, ifc := range r.ifaces {
		var recs []Record
		for _, g := range regs {
			recs = appendUnique(recs, r.serviceRecords(g)...)
		}
		if host || len(regs) > 0 {
			recs = append(recs, r.hostRecords(ifc)...)
		}
		r.sendRecords(ifc.Index, nil, recs, nil)
	}
	if count <= 1 {
		return
	}
	r.cfg.Clock.AfterFunc(announceGap, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.closed {
			return
		}
		var still []*Registration
		for i, g := range regs {
			if !g.gone && g.st.announced && g.gen == gens[i] {
				still = append(still, g)
			}
		}
		if len(still) > 0 || (host && r.hostSt.announced) {
			r.announce(still, host, count-1)
		}
	})
}

func (r *Responder) goodbye(recs []Record) {
	for _, ifc := range r.ifaces {
		r.goodbyeOn(ifc.Index, recs)
	}
}

func (r *Responder) goodbyeOn(iface int, recs []Record) {
	if len(recs) == 0 {
		return
	}
	out := slices.Clone(recs)
	for i := range out {
		out[i].TTL = 0
	}
	r.sendRecords(iface, nil, out, nil)
}

// Receiving.

func (r *Responder) receive(p Packet) {
	m, err := Parse(p.Data)
	if err != nil {
		return
	}
	r.mu.Lock()
	if ifc, ok := r.iface(p.Iface); !ok || !onLink(ifc, p.From.Addr()) {
		r.mu.Unlock()
		return
	}
	defer func() {
		notify := r.notify
		r.notify = nil
		r.mu.Unlock()
		for _, f := range notify {
			f()
		}
	}()
	if r.closed {
		return
	}
	if m.Response {
		r.checkConflicts(m)
		return
	}
	r.checkProbeTieBreak(m, p.Iface)
	if pq := r.pending[p.From]; pq != nil {
		// More of a truncated query (RFC 6762 7.2): merge, answer when its timer fires.
		r.addKnown(pq, m.Answers)
		for _, q := range m.Questions {
			if len(pq.questions) < maxPendingQuestions {
				pq.questions = append(pq.questions, q)
			}
		}
		return
	}
	if len(m.Questions) == 0 {
		return
	}
	if p.From.Port() != Port {
		r.replyLegacy(p, m)
		return
	}
	pq := &pendingQuery{iface: p.Iface, from: p.From, questions: m.Questions, probe: len(m.Authorities) > 0}
	r.addKnown(pq, m.Answers)
	if m.Truncated && len(r.pending) < maxPending {
		// More known answers follow; with too many waiting, answer at once.
		r.pending[p.From] = pq
		r.cfg.Clock.AfterFunc(r.jitter(400*time.Millisecond, 500*time.Millisecond), func() {
			r.mu.Lock()
			defer r.mu.Unlock()
			if r.pending[pq.from] == pq {
				delete(r.pending, pq.from)
			}
			if !r.closed {
				r.reply(pq, true)
			}
		})
		return
	}
	r.reply(pq, false)
}

// addKnown keeps the known answers that are records we publish there, up to a bound.
func (r *Responder) addKnown(pq *pendingQuery, recs []Record) {
	ps := r.published(pq.iface)
	for _, rec := range recs {
		if len(ps.recs) == 0 {
			return
		}
		k := recordKey(rec)
		if _, ours := ps.index[k]; !ours {
			continue
		}
		if pq.known == nil {
			pq.known = map[string]uint32{}
		}
		if old, ok := pq.known[k]; ok || len(pq.known) < maxKnownAnswers {
			pq.known[k] = max(old, rec.TTL)
		}
	}
}

// answers computes the answer and additional records for questions on ifc,
// leaving out known answers with at least half our TTL (RFC 6762 7.1).
func (r *Responder) answers(ifc Interface, qs []Question, known map[string]uint32) (ans, add []Record, shared bool, allQU bool) {
	ps := r.published(ifc.Index)
	allQU = true
	seen := map[int]bool{}
	var ansIdx []int
	take := func(i int) bool {
		if seen[i] {
			return false
		}
		seen[i] = true
		if ttl, ok := known[ps.keys[i]]; ok && ttl >= ps.recs[i].TTL/2 {
			return false
		}
		return true
	}
	for _, q := range qs {
		found := false
		for _, i := range ps.byName[q.Name.key()] {
			if matches(q, ps.recs[i]) {
				found = true
				if take(i) {
					ansIdx = append(ansIdx, i)
				}
			}
		}
		if !found && q.Type != TypeANY && (q.Class == ClassIN || q.Class == ClassANY) {
			// Negative answer for a name we own (RFC 6762 6.1).
			for _, i := range ps.byName[q.Name.key()] {
				if ps.recs[i].Type() == TypeNSEC {
					found = true
					if take(i) {
						ansIdx = append(ansIdx, i)
					}
				}
			}
		}
		if found && !q.Unicast {
			allQU = false
		}
	}
	for _, i := range ansIdx {
		ans = append(ans, ps.recs[i])
	}
	for _, rec := range ans {
		if rec.Type() == TypePTR {
			shared = true
		}
		for _, n := range r.additionalNames(rec) {
			for _, i := range ps.byName[n.key()] {
				if ps.recs[i].Type() != TypePTR && take(i) {
					add = append(add, ps.recs[i])
				}
			}
		}
	}
	return ans, add, shared, allQU
}

// matches reports whether rec answers q: type and class equal or ANY, same name.
func matches(q Question, rec Record) bool {
	return (q.Type == TypeANY || q.Type == rec.Type()) && (q.Class == ClassANY || q.Class == rec.Class) && q.Name.Equal(rec.Name)
}

// additionalNames are the names whose records follow rec: PTR to SRV, TXT and
// addresses, SRV to addresses (RFC 6763 12).
func (r *Responder) additionalNames(rec Record) []Name {
	switch d := rec.Data.(type) {
	case PTR:
		if rec.Name.Equal(ServicesName) {
			return nil
		}
		return []Name{d.Target, r.hostName()}
	case SRV:
		return []Name{d.Target}
	}
	return nil
}

// reply answers a query: unicast when every answered question asked for it
// (RFC 6762 5.4), otherwise multicast; shared answers wait 20-120 ms (RFC 6762 6).
func (r *Responder) reply(pq *pendingQuery, delayed bool) {
	ifc, ok := r.iface(pq.iface)
	if !ok {
		return
	}
	ans, add, shared, allQU := r.answers(ifc, pq.questions, pq.known)
	if len(ans) == 0 {
		return
	}
	if allQU {
		to := pq.from
		r.sendRecords(ifc.Index, &to, ans, add)
		return
	}
	if !shared || delayed {
		gap := multicastGap
		if pq.probe {
			gap = multicastGapProbe
		}
		ans, add = r.rateLimit(ifc.Index, ans, gap), r.rateLimit(ifc.Index, add, gap)
		if len(ans) > 0 {
			r.sendRecords(ifc.Index, nil, ans, add)
		}
		return
	}
	r.cfg.Clock.AfterFunc(r.jitter(20*time.Millisecond, 120*time.Millisecond), func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if !r.closed {
			r.reply(pq, true)
		}
	})
}

// replyLegacy answers a one-shot query from a port other than 5353 (RFC 6762 6.7).
func (r *Responder) replyLegacy(p Packet, m *Message) {
	ifc, ok := r.iface(p.Iface)
	if !ok {
		return
	}
	ans, add, _, _ := r.answers(ifc, m.Questions, nil)
	if len(ans) == 0 {
		return
	}
	cap10 := func(recs []Record) []Record {
		out := noFlush(recs)
		for i := range out {
			out[i].TTL = min(out[i].TTL, legacyTTL)
		}
		return out
	}
	resp := &Message{ID: m.ID, Response: true, Authoritative: true, Questions: m.Questions, Answers: cap10(ans), Additionals: cap10(add)}
	from := p.From
	r.send(ifc.Index, &from, resp)
}

// rateLimit drops records multicast on iface less than gap ago.
func (r *Responder) rateLimit(iface int, recs []Record, gap time.Duration) []Record {
	now := r.cfg.Clock.Now()
	last := r.lastMC[iface]
	return slices.DeleteFunc(slices.Clone(recs), func(rec Record) bool {
		t, ok := last[recordKey(rec)]
		return ok && now.Sub(t) < gap
	})
}

// noteMulticast records when recs went out on iface; entries older than the
// gap are dropped once the table is large.
func (r *Responder) noteMulticast(iface int, recs []Record) {
	now := r.cfg.Clock.Now()
	if r.lastMC == nil {
		r.lastMC = map[int]map[string]time.Time{}
	}
	m := r.lastMC[iface]
	if m == nil {
		m = map[string]time.Time{}
		r.lastMC[iface] = m
	}
	if len(m) > 1024 {
		for k, t := range m {
			if now.Sub(t) >= multicastGap {
				delete(m, k)
			}
		}
	}
	for _, rec := range recs {
		if rec.TTL > 0 {
			m[recordKey(rec)] = now
		}
	}
}

// sendRecords sends answers (and additionals where they fit), split over
// several packets when needed.
func (r *Responder) sendRecords(iface int, to *netip.AddrPort, ans, add []Record) {
	if to == nil {
		r.noteMulticast(iface, append(slices.Clone(ans), add...))
	}
	for len(ans) > 0 {
		n := len(ans)
		for n > 1 {
			if _, _, err := (&Message{Response: true, Answers: ans[:n]}).pack(maxPacket); err == nil {
				break
			}
			n /= 2
		}
		m := &Message{Response: true, Authoritative: true, Answers: ans[:n]}
		if n == len(ans) {
			m.Additionals = add
		}
		r.send(iface, to, m)
		ans = ans[n:]
	}
}

func (r *Responder) send(iface int, to *netip.AddrPort, m *Message) {
	b, _, err := m.pack(maxPacket)
	if err != nil {
		return
	}
	if to != nil {
		_ = r.conn.Unicast(iface, *to, b)
		return
	}
	_ = r.conn.Multicast(iface, b)
}

// Conflicts (RFC 6762 8.2, 9).

// ours reports whether rec is one of our records on any interface, our
// addresses included, so our own packets heard back are no conflict.
func (r *Responder) ours(rec Record) bool { return r.state().ours[recordKey(rec)] }

func (r *Responder) checkConflicts(m *Message) {
	recs := append(slices.Clone(m.Answers), m.Additionals...)
	hostConflict := false
	var regConflicts []*Registration
	names := r.state().names
	for _, rec := range recs {
		if rec.TTL == 0 || !names[rec.Name.key()] || r.ours(rec) {
			continue
		}
		if rec.Name.Equal(r.hostName()) && (!r.hostSt.announced || rec.Type() == TypeA || rec.Type() == TypeAAAA) {
			hostConflict = true
		}
		for _, g := range r.regs {
			if !rec.Name.Equal(g.name()) {
				continue
			}
			if !g.st.announced || rec.Type() == TypeSRV || rec.Type() == TypeTXT {
				regConflicts = appendReg(regConflicts, g)
			}
		}
	}
	if hostConflict {
		r.hostRenamed()
	}
	for _, g := range regConflicts {
		r.regConflict(g, 0)
	}
}

func appendReg(regs []*Registration, g *Registration) []*Registration {
	if slices.Contains(regs, g) {
		return regs
	}
	return append(regs, g)
}

// checkProbeTieBreak compares a probe for one of our probing names with what we
// probe on that interface; the lexicographically later set wins (RFC 6762 8.2)
// and our own probe heard back is equal.
func (r *Responder) checkProbeTieBreak(m *Message, iface int) {
	ifc, ok := r.iface(iface)
	if len(m.Authorities) == 0 || !ok {
		return
	}
	lose := func(n Name, ours []Record) bool {
		var theirs []Record
		for _, rec := range m.Authorities {
			if rec.Name.Equal(n) {
				theirs = append(theirs, rec)
			}
		}
		return len(theirs) > 0 && compareRecordSets(ours, theirs) < 0
	}
	if !r.hostSt.announced && r.hostSt.probes > 0 {
		if lose(r.hostName(), r.hostAddrRecords(ifc)) {
			r.hostSt = probeState{notBefore: r.cfg.Clock.Now().Add(lostProbeDelay)}
			r.touch()
			r.startProbing()
		}
	}
	for _, g := range r.regs {
		if !g.st.announced && g.st.probes > 0 && lose(g.name(), r.proposed(g)) {
			r.regConflict(g, lostProbeDelay)
		}
	}
}

// compareRecordSets orders two record sets by class, type and raw data,
// record by record after sorting; a longer set wins a common prefix (RFC 6762 8.2).
func compareRecordSets(a, b []Record) int {
	sortRecs := func(rs []Record) []Record {
		out := slices.Clone(rs)
		slices.SortFunc(out, compareRecord)
		return out
	}
	a, b = sortRecs(a), sortRecs(b)
	for i := range min(len(a), len(b)) {
		if c := compareRecord(a[i], b[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(a), len(b))
}

func compareRecord(a, b Record) int {
	if c := cmp.Compare(a.Class, b.Class); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Type(), b.Type()); c != 0 {
		return c
	}
	return bytes.Compare(rdataBytes(a.Data, false), rdataBytes(b.Data, false))
}

// regConflict renames g when it can and probes it again after delay.
func (r *Responder) regConflict(g *Registration, delay time.Duration) {
	r.touch()
	old := g.label
	renamed := ""
	if delay == 0 {
		if g.svc.Rename == nil {
			r.conflictEvent(old, "")
			return
		}
		renamed = g.svc.Rename()
		g.label = renamed
		g.svc.Instance = renamed
		g.gen++
		r.noteConflict()
		r.conflictEvent(old, renamed)
	}
	g.st = probeState{notBefore: r.cfg.Clock.Now().Add(delay)}
	r.startProbing()
}

func (r *Responder) conflictEvent(old, renamed string) {
	if f := r.cfg.OnConflict; f != nil {
		r.notify = append(r.notify, func() { f(old, renamed) })
	}
}

// hostRenamed picks a new host name and probes everything again.
func (r *Responder) hostRenamed() {
	old := r.host
	h, err := NewHostName(r.cfg.Rand)
	if err != nil {
		return
	}
	r.host = h
	r.touch()
	r.noteConflict()
	r.conflictEvent(old, h)
	r.hostSt = probeState{}
	for _, g := range r.regs {
		g.st = probeState{}
		g.gen++
	}
	r.startProbing()
}

// noteConflict waits 5 s before probing after 15 conflicts in 10 s (RFC 6762 8.1).
func (r *Responder) noteConflict() {
	now := r.cfg.Clock.Now()
	r.recent = append(slices.DeleteFunc(r.recent, func(t time.Time) bool { return now.Sub(t) > conflictWindow }), now)
	if len(r.recent) >= conflictLimit {
		r.pauseTo = now.Add(conflictBackoff)
	}
}

func (r *Responder) jitter(lo, hi time.Duration) time.Duration { return jitter(r.cfg.Rand, lo, hi) }

// rdataBytes is the uncompressed data of d, names lowercased when fold is set:
// folded for equality, raw for the probe tie-break order (RFC 6762 8.2).
func rdataBytes(d RData, fold bool) []byte {
	p := newPacker(nil)
	p.compress = false
	if fold {
		d = foldNames(d)
	}
	if err := d.pack(p); err != nil {
		return nil
	}
	return p.buf
}

func foldNames(d RData) RData {
	lower := func(n Name) Name {
		out := make(Name, len(n))
		for i, l := range n {
			out[i] = string(bytes.ToLower([]byte(l)))
		}
		return out
	}
	switch v := d.(type) {
	case PTR:
		return PTR{Target: lower(v.Target)}
	case SRV:
		v.Target = lower(v.Target)
		return v
	case NSEC:
		return NSEC{Next: lower(v.Next), Types: v.Types}
	}
	return d
}

// sameRecord reports whether a and b are the same record: name, type, class and data.
func sameRecord(a, b Record) bool {
	return a.Type() == b.Type() && a.Class == b.Class && a.Name.Equal(b.Name) &&
		bytes.Equal(rdataBytes(a.Data, true), rdataBytes(b.Data, true))
}
