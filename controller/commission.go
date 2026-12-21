package controller

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"

	"github.com/Domktorymysli/vclu-loom/cert"
	"github.com/Domktorymysli/vclu-loom/client"
	"github.com/Domktorymysli/vclu-loom/clock"
	bi "github.com/Domktorymysli/vclu-loom/clusters/basicinformation"
	gc "github.com/Domktorymysli/vclu-loom/clusters/generalcommissioning"
	oc "github.com/Domktorymysli/vclu-loom/clusters/operationalcredentials"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/mdns"
	"github.com/Domktorymysli/vclu-loom/onboarding"
	"github.com/Domktorymysli/vclu-loom/securechannel"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Step is a stage of commissioning (spec 5.5; connectedhomeip CommissioningStage). Network
// Commissioning is not one: the nodes are already on the network.
type Step uint8

const (
	StepDiscovery            Step = iota + 1 // find the node in commissioning mode (4.3.1)
	StepPASE                                 // PASE with the setup passcode (4.14.1)
	StepReadInfo                             // Basic Information, General Commissioning
	StepArmFailSafe                          // ArmFailSafe (11.10.7.2)
	StepRegulatory                           // SetRegulatoryConfig (11.10.7.4)
	StepAttestation                          // PAI, DAC, AttestationRequest, verification (6.2.3)
	StepCSR                                  // CSRRequest, NOCSR verification (6.4.6.1)
	StepTrustedRoot                          // AddTrustedRootCertificate (11.18.6.13)
	StepAddNOC                               // AddNOC (11.18.6.8)
	StepOperationalDiscovery                 // find the node on our fabric (4.3.2)
	StepCASE                                 // CASE (4.14.2)
	StepComplete                             // CommissioningComplete (11.10.7.6)
)

var stepNames = [...]string{"", "discovery", "PASE", "read commissioning info", "arm fail-safe", "regulatory config",
	"device attestation", "CSR", "add trusted root", "add NOC", "operational discovery", "CASE", "commissioning complete"}

func (s Step) String() string {
	if int(s) < len(stepNames) && s > 0 {
		return stepNames[s]
	}
	return fmt.Sprintf("step %d", uint8(s))
}

// CommissionError is a failed commissioning: the step and why.
type CommissionError struct {
	Step Step
	Err  error
}

func (e *CommissionError) Error() string {
	return fmt.Sprintf("controller: commissioning failed at %v: %v", e.Step, e.Err)
}

func (e *CommissionError) Unwrap() error { return e.Err }

// ErrCommissioning is a General Commissioning or Operational Credentials error response.
var ErrCommissioning = errors.New("controller: the node refused")

// NOCError is an Operational Credentials NOCResponse with a status other than OK (11.18.6.10):
// TableFull when the node has no free fabric, FabricConflict when it is on our fabric already.
// It matches ErrCommissioning.
type NOCError struct {
	Command string // "AddNOC", "RemoveFabric"
	Status  oc.NodeOperationalCertStatusEnum
	Debug   string // the node's DebugText, untrusted
}

func (e *NOCError) Error() string {
	return fmt.Sprintf("%v: %s: status %d %s", ErrCommissioning, e.Command, e.Status, e.Debug)
}

func (e *NOCError) Is(target error) bool { return target == ErrCommissioning }

// CommissionRequest is what to commission.
type CommissionRequest struct {
	// Code is the QR code ("MT:...") or the manual pairing code.
	Code string
	// Payload, when set, is used instead of Code: the passcode and discriminator a phone's
	// hand-off gives (Android CommissioningService metadata, iOS MatterSupport payload).
	Payload *onboarding.Payload
	// Address, when valid, is where the node waits in commissioning mode: no discovery.
	Address netip.AddrPort
	// NodeID to give the node; 0 draws a free one.
	NodeID uint64
	// Label is the controller's own name for the node.
	Label string
	// Location for SetRegulatoryConfig; unset takes the node's capability (IndoorOutdoor when it
	// has both). CountryCode defaults to "XX".
	Location    dm.Optional[gc.RegulatoryLocationTypeEnum]
	CountryCode string
}

// commissioning runs the steps on the loop (connectedhomeip AutoCommissioner order).
type commissioning struct {
	c        *Controller
	req      CommissionRequest
	payload  onboarding.Payload
	nodeID   uint64
	step     Step
	done     func(NodeInfo, error)
	finished bool

	cands      candidates
	browsing   bool
	stopBrowse func()
	timer      clock.Timer
	pasing     *securechannel.Initiator
	lastErr    error

	pase     *session.Secure
	cs       *session.Secure // CASE after AddNOC
	cancelOp func()
	armed    bool
	nocAdded bool

	info       client.BasicInfo
	basic      gc.BasicCommissioningInfo
	locCap     gc.RegulatoryLocationTypeEnum
	hasLocCap  bool
	dac, pai   []byte
	attNonce   []byte
	attested   *cert.Attestation
	csrNonce   []byte
	fabricIdx  uint8
	opAddrs    []netip.AddrPort
	stopLookup func()
}

// Commission commissions a node and returns it once CommissioningComplete succeeded and the
// node is stored. On failure the node's fail-safe is disarmed (or left to expire) and a
// *CommissionError names the step. Canceling ctx stops it the same way.
func (c *Controller) Commission(ctx context.Context, req CommissionRequest) (NodeInfo, error) {
	type result struct {
		n   NodeInfo
		err error
	}
	ch := make(chan result, 1)
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return NodeInfo{}, ErrClosed
	}
	var cm *commissioning
	c.post(func() {
		cm, _ = c.startCommissioning(req, func(n NodeInfo, err error) { ch <- result{n, err} })
	})
	select {
	case r := <-ch:
		return r.n, r.err
	case <-c.closedCh:
	case <-ctx.Done():
		c.post(func() {
			if cm != nil {
				cm.fail(ctx.Err())
			}
		})
		select {
		case r := <-ch:
			return r.n, r.err
		case <-c.closedCh:
		}
	}
	select {
	case r := <-ch:
		return r.n, r.err
	default:
		return NodeInfo{}, ErrClosed
	}
}

// startCommissioning begins on the loop; done is called once, on the loop.
func (c *Controller) startCommissioning(req CommissionRequest, done func(NodeInfo, error)) (*commissioning, error) {
	cm := &commissioning{c: c, req: req, done: done, step: StepDiscovery}
	fail := func(err error) (*commissioning, error) {
		cm.finished = true
		done(NodeInfo{}, &CommissionError{Step: StepDiscovery, Err: err})
		return nil, err
	}
	if req.Payload != nil {
		cm.payload = *req.Payload
	} else {
		ps, err := onboarding.Parse(req.Code)
		if err != nil {
			return fail(fmt.Errorf("setup code: %w", err))
		}
		if len(ps) != 1 {
			return fail(fmt.Errorf("setup code holds %d payloads", len(ps)))
		}
		cm.payload = ps[0]
	}
	if !onboarding.ValidPasscode(cm.payload.Passcode) {
		return fail(errors.New("setup code: invalid passcode"))
	}
	if req.CountryCode != "" && len(req.CountryCode) != 2 {
		return fail(errors.New("country code must have 2 characters")) // TestAutoCommissioner DetectsCountryCodeExceedsBuffer
	}
	var err error
	cm.nodeID = req.NodeID
	taken := func(id uint64) bool { _, ok := c.reg.get(id); return ok || c.busy[id] || id == c.fabric.NodeID() }
	if cm.nodeID == 0 {
		if cm.nodeID, err = randomNodeID(c.cfg.Rand, taken); err != nil {
			return fail(err)
		}
	} else if cm.nodeID < minOperationalNodeID || cm.nodeID > maxOperationalNodeID || taken(cm.nodeID) {
		return fail(fmt.Errorf("node ID %016X not available", cm.nodeID))
	}
	c.busy[cm.nodeID] = true
	c.comms[cm] = struct{}{}
	if c.onStep != nil {
		c.onStep(StepDiscovery)
	}
	cm.discover()
	return cm, nil
}

func (cm *commissioning) logf(format string, args ...any) {
	cm.c.logf("commission %016X: "+format, append([]any{cm.nodeID}, args...)...)
}

// fail ends commissioning at the current step and cleans up.
func (cm *commissioning) fail(err error) {
	if cm.finished {
		return
	}
	cm.finished = true
	step := cm.step
	cm.logf("failed at %v: %v", step, err)
	cm.stopDiscovery()
	if cm.stopLookup != nil {
		cm.stopLookup()
	}
	if cm.timer != nil {
		cm.timer.Stop()
	}
	if cm.pasing != nil {
		cm.pasing.Cancel()
	}
	if cm.cancelOp != nil {
		cm.cancelOp()
	}
	end := func() {
		if cm.pase != nil {
			cm.pase.Close()
		}
		if cm.cs != nil {
			cm.cs.Close()
		}
		delete(cm.c.busy, cm.nodeID)
		delete(cm.c.comms, cm)
		cm.done(NodeInfo{}, &CommissionError{Step: step, Err: err})
	}
	// Disarm so the node reverts now and another attempt can start (DeviceCommissioner::
	// CleanupCommissioning: ArmFailSafe(0)); without an answer it expires by itself.
	s := cm.cs
	if s == nil || !s.Active() {
		s = cm.pase
	}
	if !cm.armed || s == nil || !s.Active() {
		end()
		return
	}
	_, derr := cm.c.engine.Invoke(s, client.Command{Endpoint: 0, Cluster: gc.ID, Command: uint32(gc.CommandArmFailSafe),
		Fields: &gc.ArmFailSafeRequest{ExpiryLengthSeconds: 0, Breadcrumb: 0}}, func(_ client.InvokeResult, err error) {
		if err != nil {
			cm.logf("disarming the fail-safe: %v", err)
		}
		end()
	})
	if derr != nil {
		end()
	}
}

func (cm *commissioning) at(s Step) bool {
	if cm.finished {
		return false
	}
	if cm.c.onStep != nil && cm.step != s {
		cm.c.onStep(s)
	}
	cm.step = s
	cm.cancelOp = nil
	return true
}

// Discovery (5.5 step 1; SetUpCodePairer): the given address, or every node advertising the
// payload's discriminator, tried one by one until PASE succeeds.
func (cm *commissioning) discover() {
	if cm.req.Address.IsValid() {
		cm.cands.add(candidate{addr: cm.req.Address, discriminator: cm.payload.Discriminator.Value})
		cm.tryNext()
		return
	}
	if cm.c.disc == nil {
		cm.fail(errors.New("no discovery and no address"))
		return
	}
	f := mdns.Filter{Type: mdns.FilterLongDiscriminator, Code: uint64(cm.payload.Discriminator.Value)}
	if cm.payload.Discriminator.Short {
		f = mdns.Filter{Type: mdns.FilterShortDiscriminator, Code: uint64(cm.payload.Discriminator.Value)}
	}
	cm.browsing = true
	cm.timer = cm.c.after(cm.c.cfg.DiscoveryTimeout, func() {
		cm.stopDiscovery()
		cm.exhausted()
	})
	cm.stopBrowse = cm.c.disc.Commissionable(f, func(n Commissionable) {
		cm.c.post(func() { cm.found(n) })
	})
}

func (cm *commissioning) stopDiscovery() {
	cm.browsing = false
	if cm.stopBrowse != nil {
		cm.stopBrowse()
		cm.stopBrowse = nil
	}
}

func (cm *commissioning) found(n Commissionable) {
	if cm.finished || cm.pase != nil {
		return
	}
	if n.TXT.CommissioningMode == 0 {
		return // not in commissioning mode
	}
	if !cm.matches(n.TXT) {
		return
	}
	added := false
	for _, c := range candidatesOf(n) {
		added = cm.cands.add(c) || added
	}
	if added && cm.pasing == nil {
		cm.tryNext()
	}
}

// matches checks the discriminator and the payload's vendor and product.
func (cm *commissioning) matches(t mdns.CommissionableTXT) bool {
	d := cm.payload.Discriminator
	if d.Short {
		if t.LongDiscriminator>>8 != d.Value {
			return false
		}
	} else if t.LongDiscriminator != d.Value {
		return false
	}
	if v, ok := t.VendorID.Get(); ok && cm.payload.VendorID != 0 && v != cm.payload.VendorID {
		return false
	}
	if p, ok := t.ProductID.Get(); ok && cm.payload.ProductID != 0 && p != cm.payload.ProductID {
		return false
	}
	return true
}

// tryNext starts PASE with the next candidate. A failure keeps discovery running
// (TestSetUpCodePairer PASEFailure_DNSSDStaysAlive).
func (cm *commissioning) tryNext() {
	if !cm.at(StepPASE) {
		return
	}
	cand, ok := cm.cands.next()
	if !ok {
		cm.pasing = nil
		if !cm.browsing {
			cm.exhausted()
		}
		return
	}
	cm.logf("PASE with %v", cand.addr)
	var init *securechannel.Initiator
	init, err := securechannel.Pair(securechannel.InitiatorConfig{Sessions: cm.c.sm, Exchanges: cm.c.ex, Clock: cm.c.cfg.Clock,
		Post: cm.c.post, Peer: cand.addr, Passcode: cm.payload.Passcode, Params: securechannel.DefaultSessionParameters(),
		Done: func(e securechannel.Established, err error) {
			if cm.finished || cm.pasing != init {
				if e.Session != nil {
					e.Session.Close()
				}
				return
			}
			cm.pasing = nil
			if err != nil {
				cm.lastErr = err
				cm.logf("PASE with %v: %v", cand.addr, err)
				cm.tryNext()
				return
			}
			cm.pase = e.Session
			cm.stopDiscovery()
			if cm.timer != nil {
				cm.timer.Stop()
			}
			cm.readInfo()
		}})
	if err != nil {
		cm.lastErr = err
		cm.tryNext()
		return
	}
	cm.pasing = init
}

// exhausted: discovery ended and every candidate failed (SetUpCodePairer
// StopPairingIfTransportsExhausted).
func (cm *commissioning) exhausted() {
	if cm.finished || cm.pase != nil || cm.pasing != nil {
		return
	}
	if cm.lastErr != nil {
		cm.fail(cm.lastErr)
		return
	}
	cm.step = StepDiscovery
	cm.fail(fmt.Errorf("%w: no node in commissioning mode with discriminator %d", ErrNotFound, cm.payload.Discriminator.Value))
}

// invoke sends a command on the PASE session (or s) and decodes its response into resp.
func (cm *commissioning) invoke(s *session.Secure, cluster, cmd uint32, fields im.Encoder, resp interface {
	DecodeTLV(r *tlv.Reader) error
}, next func()) {
	cancel, err := cm.c.engine.Invoke(s, client.Command{Endpoint: 0, Cluster: cluster, Command: cmd, Fields: fields},
		func(r client.InvokeResult, err error) {
			cm.cancelOp = nil
			if cm.finished {
				return
			}
			if err == nil && resp != nil {
				err = r.Decode(resp)
			}
			if err != nil {
				cm.fail(err)
				return
			}
			next()
		})
	if err != nil {
		cm.fail(err)
		return
	}
	cm.cancelOp = cancel
}

// ReadCommissioningInfo (CHIP kReadCommissioningInfo): who the node is and its fail-safe limits.
func (cm *commissioning) readInfo() {
	if !cm.at(StepReadInfo) {
		return
	}
	req := im.ReadRequest{FabricFiltered: true}
	for _, a := range []bi.AttributeID{bi.AttributeVendorName, bi.AttributeVendorID, bi.AttributeProductName,
		bi.AttributeProductID, bi.AttributeSerialNumber, bi.AttributeUniqueID} {
		req.AttributeRequests = append(req.AttributeRequests, client.Path(0, bi.ID, uint32(a)))
	}
	for _, a := range []gc.AttributeID{gc.AttributeBasicCommissioningInfo, gc.AttributeLocationCapability} {
		req.AttributeRequests = append(req.AttributeRequests, client.Path(0, gc.ID, uint32(a)))
	}
	cancel, err := cm.c.engine.Read(cm.pase, req, func(rep client.Report, err error) {
		if cm.finished {
			return
		}
		if err == nil {
			cm.info, err = client.ParseBasicInfo(rep)
		}
		if err == nil {
			v, ok := rep.Attribute(0, gc.ID, uint32(gc.AttributeBasicCommissioningInfo))
			if !ok {
				err = errors.New("BasicCommissioningInfo missing")
			} else {
				cm.basic, err = client.Decode(v, client.Struct[gc.BasicCommissioningInfo]())
			}
		}
		if err != nil {
			cm.fail(err)
			return
		}
		if v, ok := rep.Attribute(0, gc.ID, uint32(gc.AttributeLocationCapability)); ok {
			if l, err := client.Decode(v, client.DecodeUint8); err == nil {
				cm.locCap, cm.hasLocCap = gc.RegulatoryLocationTypeEnum(l), true
			}
		}
		cm.logf("vendor %#04x product %#04x %q", cm.info.VendorID, cm.info.ProductID, cm.info.ProductName)
		cm.armFailSafe()
	})
	if err != nil {
		cm.fail(err)
		return
	}
	cm.cancelOp = cancel
}

func (cm *commissioning) failSafeSeconds() uint16 {
	s := uint16(cm.c.cfg.FailSafe / time.Second)
	if m := cm.basic.MaxCumulativeFailsafeSeconds; m != 0 && s > m {
		s = m
	}
	return s
}

func refused(what string, code fmt.Stringer, ok bool) error {
	if ok {
		return nil
	}
	return fmt.Errorf("%w: %s: %v", ErrCommissioning, what, code)
}

func (cm *commissioning) armFailSafe() {
	if !cm.at(StepArmFailSafe) {
		return
	}
	var r gc.ArmFailSafeResponse
	cm.invoke(cm.pase, gc.ID, uint32(gc.CommandArmFailSafe), &gc.ArmFailSafeRequest{ExpiryLengthSeconds: cm.failSafeSeconds(), Breadcrumb: 1}, &r, func() {
		if err := refused("ArmFailSafe", commErr(r.ErrorCode), r.ErrorCode == gc.CommissioningErrorOK); err != nil {
			cm.fail(err)
			return
		}
		cm.armed = true
		cm.regulatory()
	})
}

func (cm *commissioning) regulatory() {
	if !cm.at(StepRegulatory) {
		return
	}
	loc, ok := cm.req.Location.Get()
	if !ok {
		loc = gc.RegulatoryLocationTypeIndoorOutdoor
	}
	// A node that can only be indoor or only outdoor gets that (AutoCommissioner::SetCommissioningParameters).
	if cm.hasLocCap && cm.locCap != gc.RegulatoryLocationTypeIndoorOutdoor {
		loc = cm.locCap
	}
	cc := cm.req.CountryCode
	if cc == "" {
		cc = "XX"
	}
	var r gc.SetRegulatoryConfigResponse
	cm.invoke(cm.pase, gc.ID, uint32(gc.CommandSetRegulatoryConfig), &gc.SetRegulatoryConfigRequest{NewRegulatoryConfig: loc,
		CountryCode: cc, Breadcrumb: 2}, &r, func() {
		if err := refused("SetRegulatoryConfig", commErr(r.ErrorCode), r.ErrorCode == gc.CommissioningErrorOK); err != nil {
			cm.fail(err)
			return
		}
		cm.attest()
	})
}

func (cm *commissioning) nonce() ([]byte, error) {
	b := make([]byte, cert.NonceSize)
	_, err := io.ReadFull(cm.c.cfg.Rand, b)
	return b, err
}

// Device attestation (6.2.3): PAI, DAC, AttestationRequest with a fresh nonce, then the
// policy of Config.Attestation.
func (cm *commissioning) attest() {
	if !cm.at(StepAttestation) {
		return
	}
	var pai, dac oc.CertificateChainResponse
	cm.invoke(cm.pase, oc.ID, uint32(oc.CommandCertificateChainRequest), &oc.CertificateChainRequest{CertificateType: oc.CertificateChainTypePAICertificate}, &pai, func() {
		cm.pai = pai.Certificate
		cm.invoke(cm.pase, oc.ID, uint32(oc.CommandCertificateChainRequest), &oc.CertificateChainRequest{CertificateType: oc.CertificateChainTypeDACCertificate}, &dac, func() {
			cm.dac = dac.Certificate
			n, err := cm.nonce()
			if err != nil {
				cm.fail(err)
				return
			}
			cm.attNonce = n
			var att oc.AttestationResponse
			cm.invoke(cm.pase, oc.ID, uint32(oc.CommandAttestationRequest), &oc.AttestationRequest{AttestationNonce: n}, &att, func() {
				a, err := cm.c.cfg.Attestation.verify(cert.AttestationInfo{Elements: att.AttestationElements,
					Challenge: cm.pase.AttestationChallenge(), Signature: att.AttestationSignature, DAC: cm.dac, PAI: cm.pai,
					Nonce: cm.attNonce, VendorID: cm.info.VendorID, ProductID: cm.info.ProductID})
				if err != nil {
					cm.fail(err)
					return
				}
				cm.attested = a
				cm.csr()
			})
		})
	})
}

// CSR (6.4.6.1): the NOCSR elements signed with the DAC over our nonce; the NOC is issued
// for the operational key in it.
func (cm *commissioning) csr() {
	if !cm.at(StepCSR) {
		return
	}
	n, err := cm.nonce()
	if err != nil {
		cm.fail(err)
		return
	}
	cm.csrNonce = n
	var r oc.CSRResponse
	cm.invoke(cm.pase, oc.ID, uint32(oc.CommandCSRRequest), &oc.CSRRequest{CSRNonce: n}, &r, func() {
		key, err := cert.VerifyNOCSR(r.NOCSRElements, cm.pase.AttestationChallenge(), r.AttestationSignature,
			cm.attested.Chain.DAC.PublicKey, cm.csrNonce)
		if err != nil {
			cm.fail(err)
			return
		}
		ch, err := cm.c.ca.issue(cm.nodeID, key)
		if err != nil {
			cm.fail(err)
			return
		}
		cm.addRoot(ch)
	})
}

func (cm *commissioning) addRoot(ch chain) {
	if !cm.at(StepTrustedRoot) {
		return
	}
	cm.invoke(cm.pase, oc.ID, uint32(oc.CommandAddTrustedRootCertificate), &oc.AddTrustedRootCertificateRequest{RootCACertificate: ch.RCAC}, nil, func() {
		cm.addNOC(ch)
	})
}

// AddNOC: the CASE Admin Subject is the controller's node ID (11.18.6.8).
func (cm *commissioning) addNOC(ch chain) {
	if !cm.at(StepAddNOC) {
		return
	}
	req := &oc.AddNOCRequest{NOCValue: ch.NOC, IPKValue: cm.c.ca.ipk, CaseAdminSubject: dm.SubjectID(cm.c.fabric.NodeID()),
		AdminVendorId: dm.VendorID(cm.c.cfg.VendorID)}
	if ch.ICAC != nil {
		req.ICACValue = dm.Some(ch.ICAC)
	}
	var r oc.NOCResponse
	cm.invoke(cm.pase, oc.ID, uint32(oc.CommandAddNOC), req, &r, func() {
		if r.StatusCode != oc.NodeOperationalCertStatusOK {
			cm.fail(&NOCError{Command: "AddNOC", Status: r.StatusCode, Debug: r.DebugText.Or("")})
			return
		}
		cm.nocAdded = true
		cm.fabricIdx = uint8(r.FabricIndex.Or(0))
		cm.operational()
	})
}

// Operational discovery (5.5 step 14): the node's _matter._tcp record on our fabric; the
// PASE address stands in when none shows within ResolveTimeout.
func (cm *commissioning) operational() {
	if !cm.at(StepOperationalDiscovery) {
		return
	}
	cm.c.resolve(cm.nodeID, cm.pase.Peer(), func(addrs []netip.AddrPort) {
		if cm.finished {
			return
		}
		cm.opAddrs = addrs
		cm.caseSession()
	})
}

func (cm *commissioning) caseSession() {
	if !cm.at(StepCASE) {
		return
	}
	cm.c.caseTo(cm.nodeID, cm.opAddrs, func(s *session.Secure, err error) {
		if cm.finished {
			if s != nil {
				s.Close()
			}
			return
		}
		if err != nil {
			cm.fail(err)
			return
		}
		cm.cs = s
		cm.complete()
	})
}

func (cm *commissioning) complete() {
	if !cm.at(StepComplete) {
		return
	}
	var r gc.CommissioningCompleteResponse
	cm.invoke(cm.cs, gc.ID, uint32(gc.CommandCommissioningComplete), nil, &r, func() {
		if err := refused("CommissioningComplete", commErr(r.ErrorCode), r.ErrorCode == gc.CommissioningErrorOK); err != nil {
			cm.fail(err)
			return
		}
		cm.armed = false
		cm.finish()
	})
}

func (cm *commissioning) finish() {
	c := cm.c
	n := NodeInfo{NodeID: cm.nodeID, VendorID: cm.info.VendorID, ProductID: cm.info.ProductID, VendorName: cm.info.VendorName,
		ProductName: cm.info.ProductName, SerialNumber: cm.info.SerialNumber, UniqueID: cm.info.UniqueID, Label: cm.req.Label,
		Commissioned: c.cfg.Clock.Now().UTC(), Address: cm.cs.Peer(), FabricIndex: cm.fabricIdx}
	if err := c.reg.put(n); err != nil {
		cm.fail(fmt.Errorf("storing the node: %w", err))
		return
	}
	cm.finished = true
	delete(c.busy, cm.nodeID)
	delete(c.comms, cm)
	// The node closed PASE on CommissioningComplete (11.10.7.6); ours goes too.
	cm.pase.Close()
	p := c.peerOf(cm.nodeID)
	p.gen++
	p.connecting = false
	p.established(cm.cs)
	cm.logf("commissioned at %v (fabric index %d)", n.Address, n.FabricIndex)
	cm.done(n, nil)
}

type commErr gc.CommissioningErrorEnum

func (e commErr) String() string {
	switch gc.CommissioningErrorEnum(e) {
	case gc.CommissioningErrorValueOutsideRange:
		return "ValueOutsideRange"
	case gc.CommissioningErrorInvalidAuthentication:
		return "InvalidAuthentication"
	case gc.CommissioningErrorNoFailSafe:
		return "NoFailSafe"
	case gc.CommissioningErrorBusyWithOtherAdmin:
		return "BusyWithOtherAdmin"
	}
	return fmt.Sprintf("error %d", uint8(e))
}
