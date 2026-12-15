// Command dut is a minimal commissionee for the manual PASE interop check
// (contract/pase/README.md): it answers PASE on UDP and exits 0 once a
// message arrives encrypted on the new PASE session. Not a Matter device.
package main

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/securechannel"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/transport"
)

func main() {
	listen := flag.String("listen", "[::]:5540", "UDP address")
	passcode := flag.Uint("passcode", 20202021, "setup passcode")
	iterations := flag.Uint("iterations", 1000, "PBKDF iterations")
	salt := flag.String("salt", "SPAKE2P Key Salt", "PBKDF salt (16-32 bytes)")
	timeout := flag.Duration("timeout", 60*time.Second, "give up after")
	flag.Parse()
	if err := run(*listen, uint32(*passcode), uint32(*iterations), []byte(*salt), *timeout); err != nil {
		fmt.Fprintln(os.Stderr, "dut:", err)
		os.Exit(1)
	}
}

func run(listen string, passcode, iterations uint32, salt []byte, timeout time.Duration) error {
	addr, err := netip.ParseAddrPort(listen)
	if err != nil {
		return err
	}
	v, err := securechannel.NewPasscodeVerifier(passcode, iterations, salt)
	if err != nil {
		return err
	}
	// One loop owns the stack (architecture, design decision 1).
	loop := make(chan func(), 64)
	post := func(f func()) { loop <- f }
	clk := clock.Real()
	result := make(chan error, 1)
	finish := func(err error) {
		select {
		case result <- err:
		default:
		}
	}

	ex := exchange.NewManager(exchange.Config{Clock: clk, Post: post})
	sm, err := session.NewManager(session.Config{Clock: clk, Exchanges: ex,
		OnDrop: func(from netip.AddrPort, err error) { fmt.Printf("drop from %v: %v\n", from, err) }})
	if err != nil {
		return err
	}
	conn, err := transport.ListenUDP(addr, func(p transport.Packet) { post(func() { sm.Receive(p) }) })
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	sm.Bind(conn)

	_, err = securechannel.NewResponder(securechannel.ResponderConfig{
		Sessions: sm, Dispatcher: securechannel.NewDispatcher(ex), Clock: clk, Post: post, Verifier: v,
		Params: securechannel.DefaultSessionParameters(),
		OnEstablished: func(e securechannel.Established) {
			fmt.Printf("PASE established: local session %d, peer session %d, peer %v\n",
				e.Session.LocalSessionID(), e.Session.PeerSessionID(), e.Session.Peer())
		},
		OnFailure:   func(err error) { fmt.Println("PASE attempt failed:", err) },
		OnExhausted: func() { finish(securechannel.ErrExhausted) },
	})
	if err != nil {
		return err
	}
	ex.Register(message.ProtocolInteractionModel, func(e *exchange.Exchange) exchange.Delegate {
		return delegate(func(h *message.ProtocolHeader, n int) {
			if s, ok := e.Session().(*session.Secure); ok && s.Kind() == session.PASE {
				fmt.Printf("decrypted Interaction Model opcode %#02x (%d bytes) on PASE session %d\n", h.Opcode, n, s.LocalSessionID())
				finish(nil)
			}
		})
	})
	fmt.Printf("listening on %v\n", conn.LocalAddr())
	deadline := time.After(timeout)
	for {
		select {
		case f := <-loop:
			f()
		case err := <-result:
			return err
		case <-deadline:
			return fmt.Errorf("no encrypted message within %v", timeout)
		}
	}
}

type delegate func(h *message.ProtocolHeader, n int)

func (d delegate) OnMessage(e *exchange.Exchange, h *message.ProtocolHeader, p []byte) {
	d(h, len(p))
	e.Close()
}

func (d delegate) OnDeliveryFailed(*exchange.Exchange, error) {}
