package session

import (
	"net/netip"
	"testing"
)

// FuzzReceive feeds arbitrary datagrams to a node with an active PASE session,
// an initiator unsecured context and Secure Channel accepted: no panic, the
// unsecured table stays within its cap.
func FuzzReceive(f *testing.F) {
	w := newWorld(&testing.T{})
	a, _ := w.pasePair()
	u, _ := w.alice.sm.NewUnsecured(w.bob.addr)
	f.Add(seal(&testing.T{}, a, []byte("Hello!\x00")))
	f.Add(seal(&testing.T{}, u, []byte{0x15, 0x30, 0x01, 0x00, 0x18}))
	msg, _, _ := a.Seal(paseHeader(0x40, true), make([]byte, 8))
	f.Add(msg)
	f.Add(unhex("00b80b00393000005a989ae42e8d0f7f885dfb2faa8949cf730a5728e0354610a0c4a7"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		w := newWorld(t)
		w.pasePair()
		w.bob.acceptSecureChannel()
		inject(t, w.bob.sm, PASE, 0x0bb8, 0x0bb8, false, w.alice.addr, 0, 0)
		if _, err := w.bob.sm.NewUnsecured(w.alice.addr); err != nil {
			t.Fatal(err)
		}
		from := netip.MustParseAddrPort("[fe80::a]:5540")
		w.bob.deliverFrom(from, b)
		w.bob.deliverFrom(from, b) // and again, as a duplicate
		w.net.Flush()
		if len(w.bob.sm.unsecured) > DefaultMaxUnsecured {
			t.Fatal("unsecured table over its cap")
		}
	})
}
