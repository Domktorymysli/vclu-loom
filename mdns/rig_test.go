package mdns

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
)

// rig is a responder on link "lan" (interface 1) and a querier host on the same link.
type rig struct {
	t      *testing.T
	clk    *clock.Fake
	net    *MemNetwork
	host   *MemHost
	r      *Responder
	q      Conn
	qAddr  netip.Addr
	got    []Packet // packets the querier received
	rnd    *rand.ChaCha8
	events []string // OnConflict calls
}

var epoch = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

func seeded(seed byte) *rand.ChaCha8 {
	var s [32]byte
	s[0] = seed
	return rand.NewChaCha8(s)
}

func newRig(t *testing.T, hostName string, addrs ...netip.Addr) *rig {
	t.Helper()
	g := &rig{t: t, clk: clock.NewFake(epoch), net: NewMemNetwork(), rnd: seeded(1), qAddr: mustAddr("fe80::99")}
	g.host = g.net.NewHost(MemInterface{Interface{Index: 1, Name: "eth0", Addrs: addrs}, "lan"})
	qh := g.net.NewHost(MemInterface{Interface{Index: 7, Name: "en0", Addrs: []netip.Addr{g.qAddr}}, "lan"})
	var err error
	g.q, err = qh.Listen(func(p Packet) { g.got = append(g.got, p) })
	if err != nil {
		t.Fatal(err)
	}
	g.r, err = NewResponder(ResponderConfig{
		Network: g.host, Clock: g.clk, Rand: g.rnd, HostName: hostName,
		OnConflict: func(old, renamed string) { g.events = append(g.events, old+">"+renamed) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// run advances the clock by d in 5 ms steps, delivering packets after each.
func (g *rig) run(d time.Duration) {
	g.net.Flush()
	for end := g.clk.Now().Add(d); g.clk.Now().Before(end); {
		g.clk.Advance(5 * time.Millisecond)
		g.net.Flush()
	}
}

// settle lets probing and announcing finish and forgets what was received.
func (g *rig) settle() {
	g.run(3 * time.Second)
	g.got = nil
	g.net.TakeLog()
}

func (g *rig) add(s Service) *Registration {
	g.t.Helper()
	reg, err := g.r.Add(s)
	if err != nil {
		g.t.Fatal(err)
	}
	return reg
}

// responses parses the responses the querier received, its own packets left out.
func (g *rig) responses() []*Message {
	var out []*Message
	for _, p := range g.got {
		if p.From.Addr() == g.qAddr {
			continue
		}
		m, err := Parse(p.Data)
		if err != nil {
			g.t.Fatalf("bad packet: %v", err)
		}
		if m.Response {
			out = append(out, m)
		}
	}
	return out
}

// ask multicasts a query from the querier and returns the responses within 1 s.
func (g *rig) ask(m *Message) []*Message { return g.askFor(m, time.Second) }

// askFor is ask with a window of d.
// It first waits 150 ms, so the previous reply is over a second old (RFC 6762 6 rate limit).
func (g *rig) askFor(m *Message, d time.Duration) []*Message {
	g.t.Helper()
	g.run(150 * time.Millisecond)
	g.got = nil
	b, err := m.Pack()
	if err != nil {
		g.t.Fatal(err)
	}
	if err := g.q.Multicast(7, b); err != nil {
		g.t.Fatal(err)
	}
	g.run(d)
	return g.responses()
}

func anyQuery(names ...Name) *Message {
	m := &Message{}
	for _, n := range names {
		m.Questions = append(m.Questions, Question{Name: n, Type: TypeANY, Class: ClassIN})
	}
	return m
}

// recordsOf collects answers and additionals, NSEC records left out (CHIP sends none).
func recordsOf(ms []*Message) []Record {
	var out []Record
	for _, m := range ms {
		for _, r := range append(slices.Clone(m.Answers), m.Additionals...) {
			if r.Type() != TypeNSEC {
				out = append(out, r)
			}
		}
	}
	return out
}

// expect is a record the way CHIP's CheckOnlyServer matches it: type, name and
// target; TXT entries as a set.
type expect struct {
	typ    uint16
	name   string
	target string   // PTR or SRV target
	txt    []string // TXT entries, any order
	port   uint16
}

func ptr(name, target string) expect { return expect{typ: TypePTR, name: name, target: target} }
func srv(name, target string, port uint16) expect {
	return expect{typ: TypeSRV, name: name, target: target, port: port}
}
func txt(name string, kv ...string) expect { return expect{typ: TypeTXT, name: name, txt: kv} }

func (e expect) match(r Record) bool {
	if r.Type() != e.typ || !r.Name.Equal(ParseName(e.name)) {
		return false
	}
	switch d := r.Data.(type) {
	case PTR:
		return d.Target.Equal(ParseName(e.target))
	case SRV:
		return d.Target.Equal(ParseName(e.target)) && d.Port == e.port
	case TXT:
		a, b := slices.Clone(d.Strings), slices.Clone(e.txt)
		if len(b) == 0 {
			b = []string{""}
		}
		slices.Sort(a)
		slices.Sort(b)
		return slices.Equal(a, b)
	}
	return true
}

// checkExactly requires every expected record exactly once and nothing else.
func checkExactly(t *testing.T, what string, got []Record, want ...expect) {
	t.Helper()
	used := make([]bool, len(got))
	for _, e := range want {
		found := false
		for i, r := range got {
			if !used[i] && e.match(r) {
				used[i], found = true, true
				break
			}
		}
		if !found {
			t.Errorf("%s: missing %+v", what, e)
		}
	}
	for i, r := range got {
		if !used[i] {
			t.Errorf("%s: unexpected %s", what, r)
		}
	}
	if t.Failed() {
		var b strings.Builder
		for _, r := range got {
			b.WriteString("\n  " + r.String())
		}
		t.Logf("%s: received%s", what, b.String())
	}
}
