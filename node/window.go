package node

import (
	"errors"
	"time"

	"github.com/Domktorymysli/vclu-loom/behaviors/root"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/securechannel"
)

// ErrWindowOpen is returned when a commissioning window is already open.
var ErrWindowOpen = errors.New("node: commissioning window already open")

// OpenCommissioningWindow opens a Basic Commissioning Method window with the
// node's passcode for timeout (0: until commissioned), as a user action would.
func (n *Node) OpenCommissioningWindow(timeout time.Duration) error {
	return n.openWindow(1, timeout, n.verifier, n.cfg.Discriminator)
}

// WindowOpen reports whether a commissioning window is open.
func (n *Node) WindowOpen() bool { return n.window }

// openWindow opens a window (5.4.2): PASE with the verifier, the commissionable
// advertisement, a fresh count of failed attempts (5.5.1) and the timeout.
func (n *Node) openWindow(mode uint8, timeout time.Duration, v securechannel.PasscodeVerifier, discriminator uint16) error {
	if n.window {
		return ErrWindowOpen
	}
	n.window, n.windowMode, n.windowVer, n.windowDisc, n.failures = true, mode, v, discriminator, 0
	if err := n.startPASE(); err != nil {
		n.window = false
		return err
	}
	if timeout > 0 {
		n.windowTimer = n.cfg.Clock.AfterFunc(timeout, func() {
			n.cfg.Post(func() {
				n.windowTimer = nil
				n.cfg.Logf("commissioning window timed out")
				n.closeWindow()
			})
		})
	}
	n.advertiseCommissionable()
	n.cfg.Logf("commissioning window open (discriminator %d)", discriminator)
	return nil
}

// advertiseCommissionable publishes the open window; DT is the first application device type (4.3.1.5).
func (n *Node) advertiseCommissionable() {
	dt := uint32(root.RootNodeDeviceType)
	for _, id := range n.Endpoints() {
		var types []endpoint.DeviceType
		switch e := n.apps[id].(type) {
		case *endpoint.Endpoint:
			types = e.Types
		case typed:
			types = e.DeviceTypes()
		}
		if len(types) > 0 {
			dt = types[0].ID
			break
		}
	}
	if err := n.cfg.Advertiser.Commissionable(Commissionable{Discriminator: n.windowDisc, VendorID: n.cfg.Info.VendorID,
		ProductID: n.cfg.Info.ProductID, Mode: n.windowMode, DeviceType: dt}); err != nil {
		n.cfg.Logf("commissionable advertisement: %v", err)
	}
}

// startPASE starts a PASE responder carrying the window's failure count: the limit
// of 20 failed attempts (5.5.1, CM100) holds across responders in one window.
func (n *Node) startPASE() error {
	left := securechannel.DefaultMaxFailures - n.failures
	if left <= 0 {
		n.closeWindow()
		return securechannel.ErrExhausted
	}
	var p *securechannel.Responder
	p, err := securechannel.NewResponder(securechannel.ResponderConfig{Sessions: n.sm, Dispatcher: n.disp, Clock: n.cfg.Clock,
		Post: n.cfg.Post, Verifier: n.windowVer, Params: n.params, MaxFailures: left,
		OnEstablished: func(e securechannel.Established) {
			n.failures += p.Failures()
			if n.pase == p {
				n.pase = nil // the responder stopped taking PBKDFParamRequest
			}
			n.cfg.Logf("PASE established: session %d", e.Session.LocalSessionID())
			n.root.ArmForPASE() // 5.5 step 6
		},
		OnFailure: func(err error) { n.cfg.Logf("PASE attempt failed: %v", err) },
		OnExhausted: func() {
			n.failures = securechannel.DefaultMaxFailures
			n.cfg.Logf("PASE: too many failed attempts, closing the window")
			n.pase = nil
			n.closeWindow()
		},
	})
	if err != nil {
		return err
	}
	n.pase = p
	return nil
}
