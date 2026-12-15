package transport

// Ports of connectedhomeip src/transport/raw/tests/TestUDP.cpp at commit
// 3e201930b3019c69194a6cc46f3505584dffdde0, run against both UDPConn and the
// in-memory Network, plus the size limit of spec 4.4.4. CONFORMANCE.md lists them.

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/message"
)

// TestUDP.cpp:36-39
const (
	sourceNodeID   = 123654
	destNodeID     = 111222333
	messageCounter = 18
)

var payload = []byte("Hello!\x00") // sizeof(PAYLOAD) includes the NUL

// listener opens a Conn on addr whose received packets arrive on a channel.
type listener func(t *testing.T, addr netip.AddrPort) (Conn, <-chan Packet, func())

func udpListener(t *testing.T, addr netip.AddrPort) (Conn, <-chan Packet, func()) {
	ch := make(chan Packet, 8)
	c, err := ListenUDP(addr, func(p Packet) { ch <- p })
	if err != nil {
		t.Skipf("listen %v: %v", addr, err) // e.g. no IPv6 loopback in the container
	}
	return c, ch, func() {}
}

func memListener(t *testing.T, addr netip.AddrPort) (Conn, <-chan Packet, func()) {
	n := NewNetwork()
	ch := make(chan Packet, 8)
	c, err := n.Listen(addr, func(p Packet) { ch <- p })
	if err != nil {
		t.Fatal(err)
	}
	return c, ch, func() { n.Flush() }
}

func receive(t *testing.T, ch <-chan Packet, flush func()) (Packet, bool) {
	t.Helper()
	flush()
	select {
	case p := <-ch:
		return p, true
	case <-time.After(5 * time.Second): // only the real socket can take time
		return Packet{}, false
	}
}

// TestUDP.cpp:138 CheckMessageTest, run by CheckMessageTest4 (231) and CheckMessageTest6 (244):
// a message with source, destination and counter sent to itself arrives intact.
// CheckSimpleInitTest4/6 (226, 239) are the Listen calls.
func checkMessage(t *testing.T, listen listener, addr string) {
	c, ch, flush := listen(t, netip.AddrPortFrom(netip.MustParseAddr(addr), 0))
	defer func() { _ = c.Close() }()
	if c.LocalAddr().Port() == 0 {
		t.Fatal("no port bound")
	}
	h := message.Header{Source: sourceNodeID, HasSource: true, DestNode: destNodeID, HasDestNode: true, MessageCounter: messageCounter}
	b, err := h.Append(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Send(netip.AddrPortFrom(netip.MustParseAddr(addr), c.LocalAddr().Port()), append(b, payload...)); err != nil {
		t.Fatal(err)
	}
	p, ok := receive(t, ch, flush)
	if !ok {
		t.Fatal("nothing received")
	}
	got, n, err := message.DecodeHeader(p.Data)
	if err != nil || got.Source != sourceNodeID || got.DestNode != destNodeID || got.MessageCounter != messageCounter ||
		!bytes.Equal(p.Data[n:], payload) {
		t.Fatalf("%+v % x, %v", got, p.Data[n:], err)
	}
	if p.From.Addr() != netip.MustParseAddr(addr) || p.From.Port() != c.LocalAddr().Port() {
		t.Fatalf("from %v", p.From)
	}
}

func TestCHIPCheckMessage(t *testing.T) {
	for name, l := range map[string]listener{"udp": udpListener, "memory": memListener} {
		for _, addr := range []string{"127.0.0.1", "::1"} {
			t.Run(name+"/"+addr, func(t *testing.T) { checkMessage(t, l, addr) })
		}
	}
}

// TestUDP.cpp:251 UninitializedTransportSafety: Go has no unbound UDP object;
// the part that applies is that Send after Close fails.
func TestCHIPSendAfterClose(t *testing.T) {
	for name, l := range map[string]listener{"udp": udpListener, "memory": memListener} {
		t.Run(name, func(t *testing.T) {
			c, _, _ := l(t, netip.MustParseAddrPort("127.0.0.1:0"))
			to := c.LocalAddr()
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			if err := c.Send(to, []byte{1}); !errors.Is(err, ErrClosed) {
				t.Fatalf("send after close: %v", err)
			}
		})
	}
}

// Spec 4.4.4: messages including IP and UDP headers fit in 1280 bytes; larger
// ones are neither sent nor processed.
func TestSpecMessageSizeLimit(t *testing.T) {
	v6, v4 := netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1")
	if MaxUDPPayload(v6) != 1232 || MaxUDPPayload(v4) != 1252 || MaxUDPPayload(netip.MustParseAddr("::ffff:127.0.0.1")) != 1252 {
		t.Fatal("limits")
	}
	n := NewNetwork()
	c, _ := n.Listen(netip.MustParseAddrPort("[::1]:5540"), func(Packet) {})
	if err := c.Send(netip.AddrPortFrom(v6, 1), make([]byte, 1233)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("1233 bytes over IPv6: %v", err)
	}
	if err := c.Send(netip.AddrPortFrom(v6, 1), make([]byte, 1232)); err != nil {
		t.Fatal(err)
	}
	if err := c.Send(netip.AddrPortFrom(v4, 1), make([]byte, 1252)); err != nil {
		t.Fatal(err)
	}

	// A real socket drops an oversized datagram from a sender that ignores the limit.
	ch := make(chan Packet, 4)
	u, err := ListenUDP(netip.MustParseAddrPort("127.0.0.1:0"), func(p Packet) { ch <- p })
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = u.Close() }()
	raw, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(u.LocalAddr()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	_, _ = raw.Write(make([]byte, 1253))
	_, _ = raw.Write([]byte{7})
	select {
	case p := <-ch:
		if len(p.Data) != 1 {
			t.Fatalf("oversized message delivered: %d bytes", len(p.Data))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("small message lost")
	}
}

func TestNetworkFlushAndDrop(t *testing.T) {
	n := NewNetwork()
	var got []string
	a, _ := n.Listen(netip.MustParseAddrPort("[fe80::1]:5540"), func(p Packet) { got = append(got, "a:"+string(p.Data)) })
	var b Conn
	b, _ = n.Listen(netip.MustParseAddrPort("[fe80::2]:5540"), func(p Packet) {
		got = append(got, "b:"+string(p.Data))
		_ = b.Send(p.From, []byte("re-"+string(p.Data))) // a reply sent from a handler is delivered in the same Flush
	})
	if _, err := n.Listen(b.LocalAddr(), nil); !errors.Is(err, ErrAddressInUse) {
		t.Fatal("address reused")
	}
	n.Drop = func(p Packet) bool { return string(p.Data) == "2" }
	_ = a.Send(b.LocalAddr(), []byte("1"))
	_ = a.Send(b.LocalAddr(), []byte("2"))
	_ = a.Send(netip.MustParseAddrPort("[fe80::9]:1"), []byte("lost"))
	if n.Pending() != 2 {
		t.Fatalf("pending %d", n.Pending())
	}
	if d := n.Flush(); d != 2 || n.Sent != 4 || n.Dropped != 1 {
		t.Fatalf("delivered %d, sent %d, dropped %d", d, n.Sent, n.Dropped)
	}
	if want := []string{"b:1", "a:re-1"}; len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("%v", got)
	}
}

// Bound to [::] the socket also serves IPv4 where the OS is dual stack, and
// IPv4 peers show as plain IPv4 addresses.
func TestUDPDualStack(t *testing.T) {
	ch := make(chan Packet, 1)
	u, err := ListenUDP(netip.MustParseAddrPort("[::]:0"), func(p Packet) { ch <- p })
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = u.Close() }()
	raw, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), u.LocalAddr().Port())))
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = raw.Close() }()
	if _, err := raw.Write([]byte{1}); err != nil {
		t.Skip(err)
	}
	select {
	case p := <-ch:
		if !p.From.Addr().Is4() {
			t.Fatalf("from %v", p.From)
		}
		if err := u.Send(p.From, []byte{2}); err != nil {
			t.Fatalf("reply to IPv4 from the dual-stack socket: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Skip("no dual-stack delivery on this host")
	}
}
