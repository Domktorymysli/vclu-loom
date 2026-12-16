package node_test

import (
	"bytes"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/behaviors/root"
	"github.com/Domktorymysli/vclu-loom/cert"
	bi "github.com/Domktorymysli/vclu-loom/clusters/basicinformation"
	gc "github.com/Domktorymysli/vclu-loom/clusters/generalcommissioning"
	oc "github.com/Domktorymysli/vclu-loom/clusters/operationalcredentials"
	"github.com/Domktorymysli/vclu-loom/devcreds"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/fabric"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/internal/chipvec"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/internal/testca"
	"github.com/Domktorymysli/vclu-loom/node"
	"github.com/Domktorymysli/vclu-loom/securechannel"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/tlv"
	"github.com/Domktorymysli/vclu-loom/transport"
)

// A commissioner in memory doing what chip-tool's AutoCommissioner does over IP
// (spec 5.5): PASE, ArmFailSafe, SetRegulatoryConfig, device attestation,
// CSRRequest, AddTrustedRootCertificate, AddNOC, CASE, CommissioningComplete, then
// a read of Basic Information over CASE.

const (
	fabricID     = 0x1122334455667788
	deviceNode   = 0x0000_0000_0000_0D0D
	adminNode    = 0x0000_0000_0001_B669 // chip-tool's default commissioner node ID
	adminVendor  = 0xFFF1
	failSafeSecs = 60
)

type rig struct {
	t      *testing.T
	w      *stacktest.World
	ctrl   *stacktest.Node
	devN   *node.Node
	store  *storage.Memory
	dev    *stacktest.Node // only the address
	pase   *session.Secure
	ca     *testca.CA
	logs   []string
	devCfg node.Config
	conn   transport.Conn
	setup  func(*node.Node) // adds application endpoints at each start
	fid    uint64           // fabric ID commission and caseSession use (fabricID)
	index  uint8            // fabric index AddNOC is expected to give (1)
}

func info() root.BasicInfo {
	return root.BasicInfo{VendorName: "vclu", VendorID: devcreds.VendorID, ProductName: "loom test device",
		ProductID: devcreds.ProductID, HardwareVersionString: "1", SoftwareVersion: 1, SoftwareVersionString: "0.1", UniqueID: "loom-test"}
}

func newRig(t *testing.T, opts ...func(*node.Config)) *rig { return newRigWith(t, nil, opts...) }

func newRigWith(t *testing.T, setup func(*node.Node), opts ...func(*node.Config)) *rig {
	w := stacktest.New(t)
	r := &rig{t: t, w: w, ctrl: w.Node("fe80::c"), store: storage.NewMemory(), setup: setup, fid: fabricID, index: 1}
	r.devCfg = node.Config{Store: r.store, Clock: w.Clock, Info: info(),
		Att:      devcreds.Attestation(),
		Passcode: stacktest.Passcode, Discriminator: 3840, Salt: stacktest.Salt,
		Logf: func(f string, a ...any) { r.logs = append(r.logs, f) }}
	for _, o := range opts {
		o(&r.devCfg)
	}
	r.start()
	ca, err := testca.New(1, true, fabricID, testca.DefaultNotBefore, testca.DefaultNotAfter)
	if err != nil {
		t.Fatal(err)
	}
	r.ca = ca
	return r
}

// start runs the device (again, over the same store) at fe80::d.
func (r *rig) start() {
	n, err := node.New(r.devCfg)
	if err != nil {
		r.t.Fatal(err)
	}
	r.devN = n
	if r.setup != nil {
		r.setup(n)
	}
	r.dev = &stacktest.Node{Addr: netip.MustParseAddrPort("[fe80::d]:5540")}
	c, err := r.w.Net.Listen(r.dev.Addr, n.Receive)
	if err != nil {
		r.t.Fatal(err)
	}
	n.Bind(c)
	r.conn = c
}

func (r *rig) pair() {
	s, err := r.w.Pair(r.ctrl, r.dev, stacktest.Passcode)
	if err != nil {
		r.t.Fatal(err)
	}
	r.pase = s
}

func encode(t *testing.T, v im.Encoder) []byte {
	t.Helper()
	w := tlv.NewWriter()
	if err := v.EncodeTLV(w, tlv.Anonymous()); err != nil {
		t.Fatal(err)
	}
	b, err := w.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// invoke sends one command on s and returns its InvokeResponseIB.
func (r *rig) invoke(s *session.Secure, cluster, cmd uint32, fields im.Encoder, timed bool) im.InvokeResponseIB {
	r.t.Helper()
	req := im.InvokeRequest{TimedRequest: timed, InvokeRequests: []im.CommandData{{Path: im.Concrete(0, cluster, cmd), Fields: encode(r.t, fields)}}}
	b, err := req.Encode()
	if err != nil {
		r.t.Fatal(err)
	}
	var c *stacktest.Call
	if timed {
		tb, _ := im.TimedRequest{Timeout: 1000}.Encode()
		c = r.ctrl.Request(s, im.OpTimedRequest, tb)
		r.w.Run(time.Millisecond)
		c.Send(im.OpInvokeRequest, b)
	} else {
		c = r.ctrl.Request(s, im.OpInvokeRequest, b)
	}
	r.w.Run(time.Millisecond)
	if len(c.Got) == 0 {
		r.t.Fatalf("command %#x/%#x: no response (failed %v); device log %q", cluster, cmd, c.Failed, r.logs)
	}
	m := c.Last()
	c.Close() // flushes the acknowledgement, so the device's exchange ends now
	r.w.Run(time.Millisecond)
	if m.Opcode != im.OpInvokeResponse {
		st, _ := im.DecodeStatusResponse(m.Payload)
		r.t.Fatalf("command %#x/%#x: opcode %#x status %v", cluster, cmd, m.Opcode, st.Status)
	}
	resp, err := im.DecodeInvokeResponse(m.Payload)
	if err != nil || len(resp.InvokeResponses) != 1 {
		r.t.Fatalf("%+v %v", resp, err)
	}
	return resp.InvokeResponses[0]
}

// response decodes a command response into v, failing on a status.
func (r *rig) response(ib im.InvokeResponseIB, v interface{ DecodeTLV(*tlv.Reader) error }) {
	r.t.Helper()
	if ib.Command == nil {
		r.t.Fatalf("status %v instead of a response", ib.Status.Status.Status)
	}
	rd := tlv.NewReader(ib.Command.Fields)
	_ = rd.Next()
	if err := v.DecodeTLV(rd); err != nil {
		r.t.Fatal(err)
	}
}

func status(ib im.InvokeResponseIB) im.Status {
	if ib.Status == nil {
		return 0xFF
	}
	return ib.Status.Status.Status
}

// read returns the attribute reports of one read on s.
func (r *rig) read(s *session.Secure, paths ...im.AttributePath) []im.AttributeReport {
	r.t.Helper()
	b, _ := im.ReadRequest{AttributeRequests: paths, FabricFiltered: true}.Encode()
	c := r.ctrl.Request(s, im.OpReadRequest, b)
	r.w.Run(time.Second)
	c.Close()
	r.w.Run(time.Millisecond)
	var out []im.AttributeReport
	for _, rep := range c.Reports() {
		out = append(out, rep.AttributeReports...)
	}
	return out
}

func attr(e uint16, c, a uint32) im.AttributePath {
	return im.AttributePath{Endpoint: dm.Some(e), Cluster: dm.Some(c), Attribute: dm.Some(a)}
}

func stringValue(t *testing.T, rep im.AttributeReport) string {
	t.Helper()
	if rep.Data == nil {
		t.Fatalf("status %v", rep.Status.Status.Status)
	}
	v, err := tlv.Decode(rep.Data.Data)
	if err != nil {
		t.Fatal(err)
	}
	return v[0].Str
}

// trust returns the test PAA store and the CD keys chip-tool trusts by default.
func trust(t *testing.T) (cert.PAAStore, cert.CDKeys) {
	paas := cert.PAAStore{}
	paa, err := os.ReadFile("../third_party/connectedhomeip/credentials/paa-root-certs/Chip-Test-PAA-FFF1-Cert.der")
	if err != nil {
		t.Fatal(err)
	}
	if err := paas.Add(paa); err != nil {
		t.Fatal(err)
	}
	keys := cert.CDKeys{}
	v, err := chipvec.Load("../third_party/connectedhomeip/credentials-examples", "DefaultDeviceAttestationVerifier.cpp")
	if err != nil {
		t.Fatal(err)
	}
	kid, _ := v.Get("gCdSigningKey001Kid")
	key, _ := v.Get("gCdSigningKey001PubkeyBytes")
	if err := keys.Add(kid.Data, key.Data); err != nil {
		t.Fatal(err)
	}
	return paas, keys
}

// commission runs the commissioning steps up to AddNOC over PASE and returns the
// device's NOC chain issued by the rig's CA.
func (r *rig) commission() testca.Chain {
	t := r.t
	r.pair()
	var arm gc.ArmFailSafeResponse
	r.response(r.invoke(r.pase, gc.ID, uint32(gc.CommandArmFailSafe), &gc.ArmFailSafeRequest{ExpiryLengthSeconds: failSafeSecs, Breadcrumb: 1}, false), &arm)
	if arm.ErrorCode != gc.CommissioningErrorOK {
		t.Fatalf("ArmFailSafe: %v", arm.ErrorCode)
	}
	var reg gc.SetRegulatoryConfigResponse
	r.response(r.invoke(r.pase, gc.ID, uint32(gc.CommandSetRegulatoryConfig),
		&gc.SetRegulatoryConfigRequest{NewRegulatoryConfig: gc.RegulatoryLocationTypeIndoorOutdoor, CountryCode: "PL", Breadcrumb: 2}, false), &reg)
	if reg.ErrorCode != gc.CommissioningErrorOK {
		t.Fatal(reg.ErrorCode)
	}
	// Device attestation (6.2.3), checked with our own verifier against the test PAA and CD key.
	var dac, pai oc.CertificateChainResponse
	r.response(r.invoke(r.pase, oc.ID, uint32(oc.CommandCertificateChainRequest), &oc.CertificateChainRequest{CertificateType: oc.CertificateChainTypeDACCertificate}, false), &dac)
	r.response(r.invoke(r.pase, oc.ID, uint32(oc.CommandCertificateChainRequest), &oc.CertificateChainRequest{CertificateType: oc.CertificateChainTypePAICertificate}, false), &pai)
	nonce := bytes.Repeat([]byte{0xA5}, 32)
	var att oc.AttestationResponse
	r.response(r.invoke(r.pase, oc.ID, uint32(oc.CommandAttestationRequest), &oc.AttestationRequest{AttestationNonce: nonce}, false), &att)
	paas, cdKeys := trust(t)
	result, err := cert.VerifyAttestation(cert.AttestationInfo{Elements: att.AttestationElements, Challenge: r.pase.AttestationChallenge(),
		Signature: att.AttestationSignature, DAC: dac.Certificate, PAI: pai.Certificate, Nonce: nonce,
		VendorID: devcreds.VendorID, ProductID: devcreds.ProductID}, paas, cdKeys)
	if err != nil {
		t.Fatalf("attestation: %v", err)
	}
	// CSR (6.4.6.1): the NOCSR signature by the DAC, our nonce, the operational key.
	csrNonce := bytes.Repeat([]byte{0x5A}, 32)
	var csr oc.CSRResponse
	r.response(r.invoke(r.pase, oc.ID, uint32(oc.CommandCSRRequest), &oc.CSRRequest{CSRNonce: csrNonce}, false), &csr)
	opKey, err := cert.VerifyNOCSR(csr.NOCSRElements, r.pase.AttestationChallenge(), csr.AttestationSignature,
		result.Chain.DAC.PublicKey, csrNonce)
	if err != nil {
		t.Fatalf("NOCSR: %v", err)
	}
	noc, err := r.ca.NOC(r.fid, deviceNode, nil, opKey)
	if err != nil {
		t.Fatal(err)
	}
	nocTLV, _ := noc.EncodeTLV()
	rcac, _ := r.ca.RCAC.EncodeTLV()
	icac, _ := r.ca.ICAC.EncodeTLV()
	if st := status(r.invoke(r.pase, oc.ID, uint32(oc.CommandAddTrustedRootCertificate), &oc.AddTrustedRootCertificateRequest{RootCACertificate: rcac}, false)); st != im.Success {
		t.Fatalf("AddTrustedRootCertificate: %v", st)
	}
	var nr oc.NOCResponse
	r.response(r.invoke(r.pase, oc.ID, uint32(oc.CommandAddNOC), &oc.AddNOCRequest{NOCValue: nocTLV, ICACValue: dm.Some(icac),
		IPKValue: make([]byte, 16), CaseAdminSubject: adminNode, AdminVendorId: adminVendor}, false), &nr)
	if nr.StatusCode != oc.NodeOperationalCertStatusOK || nr.FabricIndex.Or(0) != dm.FabricIndex(r.index) {
		t.Fatalf("AddNOC: %+v", nr)
	}
	return testca.Chain{RCAC: rcac, ICAC: icac, NOC: nocTLV}
}

// caseSession opens CASE from the commissioner's own fabric (node adminNode) to the device.
func (r *rig) caseSession() (*session.Secure, error) {
	ctrlFabrics, err := fabric.New(fabric.Config{Store: storage.NewMemory()})
	if err != nil {
		r.t.Fatal(err)
	}
	chain, err := r.ca.Issue(r.fid, adminNode)
	if err != nil {
		r.t.Fatal(err)
	}
	if _, err := ctrlFabrics.Add(fabric.NewFabric{RCAC: chain.RCAC, ICAC: chain.ICAC, NOC: chain.NOC, Key: chain.Key,
		VendorID: adminVendor, IPK: make([]byte, 16)}); err != nil {
		r.t.Fatal(err)
	}
	var est securechannel.Established
	var cerr error
	done := false
	if _, err := securechannel.EstablishCASE(securechannel.CASEInitiatorConfig{Sessions: r.ctrl.SM, Exchanges: r.ctrl.Ex,
		Clock: r.w.Clock, Peer: r.dev.Addr, Fabrics: ctrlFabrics, FabricIndex: 1, PeerNodeID: deviceNode,
		Params: securechannel.DefaultSessionParameters(),
		Done:   func(e securechannel.Established, err error) { est, cerr, done = e, err, true }}); err != nil {
		return nil, err
	}
	r.w.RunUntil(func() bool { return done }, time.Minute)
	if !done {
		r.t.Fatal("CASE did not finish")
	}
	return est.Session, cerr
}

func TestCommissioningEndToEnd(t *testing.T) {
	r := newRig(t)
	r.commission()
	// Fabric pending, PASE session bound to it (11.18.6.8 step 10.a).
	if f := r.devN.Fabrics().Pending(); f == nil || f.Index() != 1 {
		t.Fatal("no pending fabric")
	}
	cs, err := r.caseSession()
	if err != nil {
		t.Fatalf("CASE: %v", err)
	}
	var done gc.CommissioningCompleteResponse
	r.response(r.invoke(cs, gc.ID, uint32(gc.CommandCommissioningComplete), &gc.CommissioningCompleteRequest{}, false), &done)
	if done.ErrorCode != gc.CommissioningErrorOK {
		t.Fatalf("CommissioningComplete: %v", done.ErrorCode)
	}
	if r.devN.Fabrics().Pending() != nil || r.devN.Fabrics().Len() != 1 || r.devN.Root().FailSafe.Armed() || r.devN.WindowOpen() {
		t.Fatal("not committed")
	}
	if r.pase.Active() && r.devN.Sessions().Find(r.pase.PeerSessionID()) != nil {
		t.Fatal("PASE session kept after CommissioningComplete (11.10.7.6 step 4)")
	}
	// chip-tool basicinformation read vendor-name / product-name / software-version over CASE.
	reps := r.read(cs, attr(0, bi.ID, uint32(bi.AttributeVendorName)), attr(0, bi.ID, uint32(bi.AttributeProductName)),
		attr(0, bi.ID, uint32(bi.AttributeSoftwareVersion)))
	if len(reps) != 3 || stringValue(t, reps[0]) != "vclu" || stringValue(t, reps[1]) != "loom test device" {
		t.Fatalf("%+v", reps)
	}
	// Restart from the same store: the fabric is back, CASE works, no window opens.
	r.devN.Close()
	_ = r.conn.Close()
	r.start()
	if r.devN.Fabrics().Len() != 1 || r.devN.WindowOpen() {
		t.Fatal("fabric not restored")
	}
	cs2, err := r.caseSession()
	if err != nil {
		t.Fatalf("CASE after restart: %v", err)
	}
	if reps := r.read(cs2, attr(0, bi.ID, uint32(bi.AttributeVendorName))); len(reps) != 1 || stringValue(t, reps[0]) != "vclu" {
		t.Fatalf("%+v", reps)
	}
}
