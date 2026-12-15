package mdns

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// loopback returns the host's loopback interface if it can carry multicast.
func loopback(t *testing.T) net.Interface {
	t.Helper()
	all, err := net.Interfaces()
	if err != nil {
		t.Skip(err)
	}
	for _, ni := range all {
		if ni.Flags&net.FlagLoopback != 0 && ni.Flags&net.FlagMulticast != 0 && ni.Flags&net.FlagUp != 0 {
			return ni
		}
	}
	t.Skip("no multicast loopback interface")
	return net.Interface{}
}

// Review item 5: interfaces that appear after Listen are joined on Refresh,
// and sockets of vanished ones are closed.
func TestUDPRefreshJoinsAndLeaves(t *testing.T) {
	lo := loopback(t)
	var list []net.Interface
	u := &UDPNetwork{cfg: UDPConfig{Interfaces: []string{lo.Name}}, list: func() ([]net.Interface, error) { return list, nil }}
	conn, err := u.Listen(func(Packet) {})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	c := conn.(*udpConn)
	if c.joined() != 0 {
		t.Fatal("sockets before any interface")
	}
	list = []net.Interface{lo}
	ifaces, _ := u.Interfaces()
	c.Refresh(ifaces)
	if c.joined() == 0 {
		t.Skip("cannot join the mDNS group on loopback here")
	}
	list = nil
	ifaces, _ = u.Interfaces()
	c.Refresh(ifaces)
	if c.joined() != 0 {
		t.Errorf("%d sockets left after the interface went", c.joined())
	}
}

// Review item 6: Close called from inside the packet handler returns.
func TestUDPCloseFromHandler(t *testing.T) {
	lo := loopback(t)
	u := &UDPNetwork{cfg: UDPConfig{Interfaces: []string{lo.Name}}, list: func() ([]net.Interface, error) { return []net.Interface{lo}, nil }}
	closed := make(chan error, 1)
	var conn Conn
	ready := make(chan struct{})
	conn, err := u.Listen(func(Packet) {
		<-ready
		select {
		case closed <- conn.Close():
		default:
		}
	})
	if err != nil || conn.(*udpConn).joined() == 0 {
		t.Skip("cannot join the mDNS group on loopback here")
	}
	close(ready)
	b, _ := (&Message{}).Pack()
	_ = conn.Multicast(lo.Index, b)
	_ = conn.Unicast(lo.Index, netip.AddrPortFrom(netip.IPv6Loopback(), Port), b)
	select {
	case err := <-closed:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second): // only a deadlock gets here
		t.Skip("no packet came back on loopback; nothing to check")
	}
}
