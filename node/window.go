package node

import (
	"errors"
	"fmt"
	"time"

	"github.com/Domktorymysli/vclu-loom/behaviors/root"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/securechannel"
)

// ErrWindowOpen is returned when a commissioning window is already open.
var ErrWindowOpen = errors.New("node: commissioning window already open")

// DefaultWindowTimeout is how long a window opened by the node or the application stays
// open by default: the most 5.4.2.3.1 allows (CHIP CHIP_DEVICE_CONFIG_DISCOVERY_TIMEOUT_SECS).
const DefaultWindowTimeout = 15 * time.Minute

// windowTimeout checks a timeout against 5.4.2.3.1 (3 to 15 minutes); 0 is the default.
func windowTimeout(d time.Duration) (time.Duration, error) {
	if d == 0 {
		return DefaultWindowTimeout, nil
	}
	if d < 3*time.Minute || d > DefaultWindowTimeout {
		return 0, fmt.Errorf("node: commissioning window timeout %v not within 3 to 15 minutes", d)
	}
	return d, nil
}

// OpenCommissioningWindow opens a Basic Commissioning Method window with the node's
// passcode for timeout (0: DefaultWindowTimeout), as a user action would (5.4.2.2), also
// after too many failed attempts closed the last one. It waits for the loop, like Add.
func (n *Node) OpenCommissioningWindow(timeout time.Duration) error {
	timeout, err := windowTimeout(timeout)
	if err != nil {
		return err
	}
	return n.Do(func() error { return n.openWindow(1, timeout, n.verifier, n.cfg.Discriminator) })
}

// WindowOpen reports whether a commissioning window is open; it waits for the loop.
func (n *Node) WindowOpen() bool {
	var open bool
	_ = n.Do(func() error { open = n.window; return nil })
	return open
}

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
