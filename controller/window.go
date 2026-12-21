package controller

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/Domktorymysli/vclu-loom/client"
	ac "github.com/Domktorymysli/vclu-loom/clusters/administratorcommissioning"
	oc "github.com/Domktorymysli/vclu-loom/clusters/operationalcredentials"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/onboarding"
	"github.com/Domktorymysli/vclu-loom/securechannel"
)

// Limits of OpenCommissioningWindow (11.19.8.1, 5.1.7, 3.9).
const (
	MinWindowTimeout   = 180 * time.Second
	MaxWindowTimeout   = 900 * time.Second
	MinIterations      = 1000
	MaxIterations      = 100000
	MinSaltLength      = 16
	MaxSaltLength      = 32
	verifierLength     = 97 // w0 (32) || L (65), Crypto_PAKEValues serialized
	defaultTimedInvoke = 10 * time.Second
)

// ErrInvalid is a parameter out of range.
var ErrInvalid = errors.New("controller: invalid argument")

// WindowOptions configure an enhanced commissioning window.
type WindowOptions struct {
	Timeout time.Duration // 0: MinWindowTimeout
	// Discriminator; unset draws one.
	Discriminator dm.Optional[uint16]
	Iterations    uint32 // 0: MinIterations
	// Passcode, 0 draws one; Salt, nil draws 32 bytes.
	Passcode uint32
	Salt     []byte
	// Verifier, when set, is sent as it is (with Salt and Iterations); no setup code results
	// (CHIP CommissioningWindowVerifierParams).
	Verifier []byte
}

// Window is an open commissioning window: the setup code another ecosystem enters.
type Window struct {
	Payload    onboarding.Payload
	ManualCode string
	QRCode     string
	Timeout    time.Duration
}

// windowRequest checks the options and builds the command (CommissioningWindowOpener).
func windowRequest(o WindowOptions, rnd io.Reader) (*ac.OpenCommissioningWindowRequest, uint32, error) {
	timeout := o.Timeout
	if timeout == 0 {
		timeout = MinWindowTimeout
	}
	if timeout < MinWindowTimeout || timeout > MaxWindowTimeout {
		return nil, 0, fmt.Errorf("%w: window timeout %v", ErrInvalid, timeout)
	}
	it := o.Iterations
	if it == 0 && o.Verifier == nil {
		it = MinIterations
	}
	if it < MinIterations || it > MaxIterations {
		return nil, 0, fmt.Errorf("%w: %d PBKDF iterations", ErrInvalid, it)
	}
	disc, ok := o.Discriminator.Get()
	if !ok {
		var b [2]byte
		if _, err := io.ReadFull(rnd, b[:]); err != nil {
			return nil, 0, err
		}
		disc = binary.BigEndian.Uint16(b[:]) & 0xFFF
	}
	if disc > 0xFFF {
		return nil, 0, fmt.Errorf("%w: discriminator %d", ErrInvalid, disc)
	}
	req := &ac.OpenCommissioningWindowRequest{CommissioningTimeout: uint16(timeout / time.Second), Discriminator: disc, Iterations: it}
	if o.Verifier != nil {
		if len(o.Verifier) != verifierLength {
			return nil, 0, fmt.Errorf("%w: verifier of %d bytes", ErrInvalid, len(o.Verifier))
		}
		if len(o.Salt) < MinSaltLength || len(o.Salt) > MaxSaltLength {
			return nil, 0, fmt.Errorf("%w: salt of %d bytes", ErrInvalid, len(o.Salt))
		}
		req.PAKEPasscodeVerifier, req.Salt = o.Verifier, o.Salt
		return req, 0, nil
	}
	salt := o.Salt
	if salt == nil {
		salt = make([]byte, MaxSaltLength)
		if _, err := io.ReadFull(rnd, salt); err != nil {
			return nil, 0, err
		}
	}
	if len(salt) < MinSaltLength || len(salt) > MaxSaltLength {
		return nil, 0, fmt.Errorf("%w: salt of %d bytes", ErrInvalid, len(salt))
	}
	pin := o.Passcode
	if pin == 0 {
		var err error
		if pin, err = onboarding.RandomPasscode(rnd); err != nil {
			return nil, 0, err
		}
	}
	if !onboarding.ValidPasscode(pin) {
		return nil, 0, fmt.Errorf("%w: passcode", ErrInvalid)
	}
	v, err := securechannel.NewPasscodeVerifier(pin, it, salt)
	if err != nil {
		return nil, 0, err
	}
	req.PAKEPasscodeVerifier = append(append([]byte{}, v.W0...), v.L...)
	req.Salt = salt
	return req, pin, nil
}

// OpenCommissioningWindow opens an enhanced commissioning window on a commissioned node so
// another ecosystem can join as an admin (5.6.3, 11.19.8.1), with a fresh passcode verifier.
// The returned codes carry the node's vendor and product; the window closes by itself after
// the timeout or when the other admin finishes.
func (c *Controller) OpenCommissioningWindow(ctx context.Context, id uint64, o WindowOptions) (Window, error) {
	n, ok := c.NodeInfo(id)
	if !ok {
		return Window{}, ErrUnknownNode
	}
	req, pin, err := windowRequest(o, c.cfg.Rand)
	if err != nil {
		return Window{}, err
	}
	nc, err := c.Node(id)
	if err != nil {
		return Window{}, err
	}
	if _, err := nc.Invoke(ctx, client.Command{Endpoint: 0, Cluster: ac.ID, Command: uint32(ac.CommandOpenCommissioningWindow),
		Fields: req, Timed: defaultTimedInvoke}); err != nil {
		return Window{}, fmt.Errorf("controller: OpenCommissioningWindow: %w", err)
	}
	w := Window{Timeout: time.Duration(req.CommissioningTimeout) * time.Second}
	if o.Verifier != nil {
		return w, nil
	}
	w.Payload = onboarding.Payload{VendorID: n.VendorID, ProductID: n.ProductID, Flow: onboarding.FlowStandard,
		Capabilities: onboarding.CapOnNetwork, HasCapabilities: true, Discriminator: onboarding.LongDiscriminator(req.Discriminator),
		Passcode: pin}
	if w.QRCode, err = w.Payload.QRCode(); err != nil {
		return w, err
	}
	w.ManualCode, err = w.Payload.ManualCode()
	return w, err
}

// RemoveOptions configure RemoveNode.
type RemoveOptions struct {
	// Force forgets the node even when it cannot be told (offline, already reset).
	Force bool
}

// RemoveNode removes our fabric from the node (RemoveFabric of its CurrentFabricIndex,
// 11.18.6.12) and forgets it. Without Force a node that cannot be reached is kept.
func (c *Controller) RemoveNode(ctx context.Context, id uint64, o RemoveOptions) error {
	if _, ok := c.NodeInfo(id); !ok {
		return ErrUnknownNode
	}
	nc, err := c.Node(id)
	if err != nil {
		return err
	}
	remote := func() error {
		idx, err := client.ReadAttribute(ctx, nc, 0, oc.ID, uint32(oc.AttributeCurrentFabricIndex), client.DecodeUint8)
		if err != nil {
			return err
		}
		resp, err := client.InvokeResponse[oc.NOCResponse](ctx, nc, client.Command{Endpoint: 0, Cluster: oc.ID,
			Command: uint32(oc.CommandRemoveFabric), Fields: &oc.RemoveFabricRequest{FabricIndex: dm.FabricIndex(idx)}})
		if err != nil {
			return err
		}
		if resp.StatusCode != oc.NodeOperationalCertStatusOK {
			return &NOCError{Command: "RemoveFabric", Status: resp.StatusCode, Debug: resp.DebugText.Or("")}
		}
		return nil
	}
	rerr := remote()
	if rerr != nil && !o.Force {
		return fmt.Errorf("controller: removing node %016X: %w", id, rerr)
	}
	var err2 error
	if derr := c.do(ctx, func(done func()) {
		defer done()
		if p := c.peers[id]; p != nil {
			if p.s != nil {
				p.s.Close()
			}
			p.fail(ErrUnknownNode)
			delete(c.peers, id)
		}
		_ = c.resume.Delete(c.fabric.Index(), id)
		err2 = c.reg.remove(id)
	}); derr != nil {
		return derr
	}
	if err2 != nil {
		return err2
	}
	if rerr != nil {
		c.logf("controller: node %016X forgotten without RemoveFabric: %v", id, rerr)
	}
	return nil
}
