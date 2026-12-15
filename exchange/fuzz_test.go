package exchange

// The exchange layer takes protocol headers straight from the network (after
// decryption); arbitrary sequences of them, interleaved with sends and time,
// must never panic or leave MRP state behind.

import (
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/message"
)

func FuzzReceive(f *testing.F) {
	f.Add([]byte{0x05, 0x01, 0x00, 0x00, 0x04, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00})
	f.Add([]byte{0x06, 0x10, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x80, 0xff})
	f.Add([]byte{0x01, 0x02, 0x00, 0x00, 0x04, 0x00, 0x03, 0x04, 0x01, 0x02, 0x00, 0x00, 0x04, 0x00, 0x05})
	f.Fuzz(func(t *testing.T, b []byte) {
		w := newWorld(t, true)
		recv := &mockDelegate{retain: true}
		w.register(recv)
		w.bob.m.cfg.MaxExchanges = 8 // small, so the cap is reached
		w.dropIf = func(*node, message.ProtocolHeader) bool { return len(b)%3 == 0 }
		var mine []*Exchange
		counter := uint32(100)
		for len(b) > 0 {
			op := b[0]
			b = b[1:]
			switch op % 4 {
			case 0, 1: // a message from Alice's side, as the session layer would pass it
				h, n, err := message.DecodeProtocolHeader(b)
				if err != nil {
					return
				}
				b = b[n:]
				counter++
				w.bob.m.Receive(Incoming{Session: w.bob.sess, MessageCounter: counter - uint32(op>>4),
					Duplicate: op&0x08 != 0, Group: op&0x40 != 0, Control: op&0x20 != 0, Header: h})
			case 2: // Bob answers or closes on a responder exchange
				if recv.exchange != nil {
					if op&0x10 != 0 {
						recv.exchange.Close()
					} else {
						_ = recv.exchange.Send(echo, echoResponse, nil, SendFlags(op>>5&1))
					}
				}
			case 3: // Bob opens an exchange, or time passes
				if op&0x10 != 0 {
					if e, err := w.bob.m.NewExchange(w.bob.sess, &mockDelegate{}); err == nil {
						_ = e.Send(echo, echoRequest, nil, 0)
						mine = append(mine, e)
					} else if len(w.bob.m.exchanges) < w.bob.m.cfg.MaxExchanges {
						t.Fatalf("refused below the cap: %v", err)
					}
				} else {
					w.advance(time.Duration(op>>4) * 37 * ms)
				}
			}
			w.drain()
		}
		if len(w.bob.m.exchanges) > w.bob.m.cfg.MaxExchanges {
			t.Fatalf("%d exchanges over the cap", len(w.bob.m.exchanges))
		}
		// Every exchange closed and enough time: nothing pending on either side.
		for _, e := range append(mine, w.bob.open()...) {
			e.Close()
		}
		for _, e := range w.alice.open() {
			e.Close()
		}
		w.dropIf = func(*node, message.ProtocolHeader) bool { return true }
		w.advance(10 * time.Minute)
		if n := len(w.bob.m.exchanges) + len(w.alice.m.exchanges); n != 0 {
			t.Fatalf("%d exchanges left", n)
		}
		if p := w.clk.Pending(); len(p) != 0 {
			t.Fatalf("%d timers left", len(p))
		}
	})
}
