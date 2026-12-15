package securechannel

import (
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/session"
)

// 4.11.1.4: after PASE the device still accepts an unsolicited CloseSession, which removes
// the session on both sides; it is sent on a new exchange without the R flag.
func TestSpecCloseSessionAfterPASE(t *testing.T) {
	w := newWorld(t)
	ctrl, dev := handshake(t, w, DefaultSessionParameters(), DefaultSessionParameters())
	var closed []*session.Secure
	w.dev.disp.OnCloseSession = func(s *session.Secure) { closed = append(closed, s) }
	devID := dev.est.Session.LocalSessionID()
	n := len(w.sniffed)
	if err := CloseSession(w.ctrl.ex, ctrl.est.Session); err != nil {
		t.Fatal(err)
	}
	w.run(time.Second)
	if len(closed) != 1 || closed[0] != dev.est.Session || w.dev.sm.Find(devID) != nil || ctrl.est.Session.Active() {
		t.Fatalf("closed %v, device session still there: %v", closed, w.dev.sm.Find(devID) != nil)
	}
	if len(w.sniffed) != n+1 || !w.sniffed[n].secure {
		t.Fatalf("CloseSession sent as %d messages (acked or unencrypted)", len(w.sniffed)-n)
	}
}

// A status report that is not CloseSession, or arrives unencrypted, closes nothing; an
// unknown opcode is acknowledged and its exchange closed.
func TestDispatcherIgnoresOtherMessages(t *testing.T) {
	w := newWorld(t)
	ctrl, dev := handshake(t, w, DefaultSessionParameters(), DefaultSessionParameters())
	e, err := w.ctrl.ex.NewExchange(ctrl.est.Session, nopDelegate{})
	if err != nil {
		t.Fatal(err)
	}
	busy := BusyReport(time.Second)
	if err := sendStatus(e, busy, 0); err != nil {
		t.Fatal(err)
	}
	w.run(time.Second)
	e2, _ := w.ctrl.ex.NewExchange(ctrl.est.Session, nopDelegate{})
	if err := e2.Send(message.ProtocolSecureChannel, 0x7f, nil, 0); err != nil {
		t.Fatal(err)
	}
	w.run(time.Minute)
	cs := secureChannelReport(CodeCloseSession)
	w.rawInitiator(OpStatusReport, cs.Append(nil))
	w.run(time.Second)
	if !dev.est.Session.Active() {
		t.Fatal("session closed by a report that is not CloseSession")
	}
	if w.dev.ex.Open(dev.est.Session) {
		t.Fatal("an exchange stayed open on the device")
	}
}
