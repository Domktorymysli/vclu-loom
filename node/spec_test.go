package node_test

import (
	"slices"
	"testing"
	"time"

	ac "github.com/Domktorymysli/vclu-loom/clusters/accesscontrol"
	adm "github.com/Domktorymysli/vclu-loom/clusters/administratorcommissioning"
	gc "github.com/Domktorymysli/vclu-loom/clusters/generalcommissioning"
	oc "github.com/Domktorymysli/vclu-loom/clusters/operationalcredentials"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// 11.10.7.2.2: the fail-safe expires after AddNOC: the pending fabric, its ACL entry
// and the PASE session go; the window stays open and PASE works again.
func TestSpecFailSafeExpiryReverts(t *testing.T) {
	r := newRig(t)
	r.commission()
	if !r.devN.Root().FailSafe.State().AddNOC {
		t.Fatal("AddNOC not recorded")
	}
	r.w.Clock.Advance(failSafeSecs * time.Second)
	r.w.Run(time.Millisecond)
	if r.devN.Fabrics().Len() != 0 || r.devN.Fabrics().Pending() != nil {
		t.Fatal("fabric kept")
	}
	if r.devN.Sessions().Find(r.pase.PeerSessionID()) != nil {
		t.Fatal("PASE session kept (step 2)")
	}
	if !r.devN.WindowOpen() {
		t.Fatal("window closed by a failed attempt")
	}
	r.pair() // a new responder in the same window
	reps := r.read(r.pase, attr(0, ac.ID, uint32(ac.AttributeACL)))
	if v, _ := tlv.Decode(reps[0].Data.Data); len(v[0].Children) != 0 {
		t.Fatalf("ACL entry of the reverted fabric kept: %v", v)
	}
}

// Restart while AddNOC is pending: the device behaves as if the fail-safe expired (11.10.7.2).
func TestSpecRestartDuringFailSafe(t *testing.T) {
	r := newRig(t)
	r.commission()
	r.devN.Close()
	_ = r.conn.Close()
	r.start()
	if r.devN.Fabrics().Len() != 0 || !r.devN.WindowOpen() {
		t.Fatal("pending fabric survived a restart")
	}
	r.pair()
	reps := r.read(r.pase, attr(0, ac.ID, uint32(ac.AttributeACL)))
	if v, _ := tlv.Decode(reps[0].Data.Data); len(v[0].Children) != 0 {
		t.Fatalf("orphan ACL entry after restart: %v", v)
	}
}

// 11.10.7.2 and 11.10.7.6 error codes; 11.18.6 preconditions.
func TestSpecCommissioningErrors(t *testing.T) {
	r := newRig(t)
	r.pair()
	nonce := make([]byte, 32)
	// PASE armed the fail-safe for 60 s (5.5 step 6); ArmFailSafe(0) expires it (11.10.7.2),
	// which closes the PASE session (11.10.7.2.2 step 2).
	if !r.devN.Root().FailSafe.Armed() {
		t.Fatal("PASE did not arm the fail-safe")
	}
	var arm gc.ArmFailSafeResponse
	r.response(r.invoke(r.pase, gc.ID, uint32(gc.CommandArmFailSafe), &gc.ArmFailSafeRequest{}, false), &arm)
	if arm.ErrorCode != gc.CommissioningErrorOK || r.devN.Root().FailSafe.Armed() || r.devN.Sessions().Find(r.pase.PeerSessionID()) != nil {
		t.Fatal("ArmFailSafe(0)")
	}
	r.pair()
	r.devN.Root().FailSafe.Disarm() // as if the commissioner let the PASE fail-safe go
	// CSRRequest, AddTrustedRootCertificate without a fail-safe: FAILSAFE_REQUIRED.
	if st := status(r.invoke(r.pase, oc.ID, uint32(oc.CommandCSRRequest), &oc.CSRRequest{CSRNonce: nonce}, false)); st != im.FailsafeRequired {
		t.Fatalf("CSR without fail-safe: %v", st)
	}
	if st := status(r.invoke(r.pase, oc.ID, uint32(oc.CommandAddTrustedRootCertificate), &oc.AddTrustedRootCertificateRequest{RootCACertificate: []byte{1}}, false)); st != im.FailsafeRequired {
		t.Fatalf("root without fail-safe: %v", st)
	}
	r.response(r.invoke(r.pase, gc.ID, uint32(gc.CommandArmFailSafe), &gc.ArmFailSafeRequest{ExpiryLengthSeconds: 60}, false), &arm)
	// CommissioningComplete over PASE: InvalidAuthentication (11.10.7.6); fabric-scoped, so without a
	// fabric the IM refuses it first with UNSUPPORTED_ACCESS (8.8.2.3 step 5.b.v).
	if st := status(r.invoke(r.pase, gc.ID, uint32(gc.CommandCommissioningComplete), &gc.CommissioningCompleteRequest{}, false)); st != im.UnsupportedAccess {
		t.Fatalf("CommissioningComplete without fabric: %v", st)
	}
	// AddNOC without a CSR: MissingCsr; without a root: InvalidNOC.
	rcac, _ := r.ca.RCAC.EncodeTLV()
	add := &oc.AddNOCRequest{NOCValue: []byte{1}, IPKValue: make([]byte, 16), CaseAdminSubject: adminNode, AdminVendorId: adminVendor}
	var nr oc.NOCResponse
	r.response(r.invoke(r.pase, oc.ID, uint32(oc.CommandAddNOC), add, false), &nr)
	if nr.StatusCode != oc.NodeOperationalCertStatusInvalidNOC {
		t.Fatalf("AddNOC without root: %v", nr.StatusCode)
	}
	if st := status(r.invoke(r.pase, oc.ID, uint32(oc.CommandAddTrustedRootCertificate), &oc.AddTrustedRootCertificateRequest{RootCACertificate: []byte{1, 2}}, false)); st != im.InvalidCommand {
		t.Fatalf("bad root: %v", st)
	}
	if st := status(r.invoke(r.pase, oc.ID, uint32(oc.CommandAddTrustedRootCertificate), &oc.AddTrustedRootCertificateRequest{RootCACertificate: rcac}, false)); st != im.Success {
		t.Fatalf("root: %v", st)
	}
	if st := status(r.invoke(r.pase, oc.ID, uint32(oc.CommandAddTrustedRootCertificate), &oc.AddTrustedRootCertificateRequest{RootCACertificate: rcac}, false)); st != im.ConstraintError {
		t.Fatalf("second root: %v", st)
	}
	r.response(r.invoke(r.pase, oc.ID, uint32(oc.CommandAddNOC), add, false), &nr)
	if nr.StatusCode != oc.NodeOperationalCertStatusMissingCsr {
		t.Fatalf("AddNOC without CSR: %v", nr.StatusCode)
	}
	// A NOC for another key: InvalidPublicKey.
	var csr oc.CSRResponse
	r.response(r.invoke(r.pase, oc.ID, uint32(oc.CommandCSRRequest), &oc.CSRRequest{CSRNonce: nonce}, false), &csr)
	other, _ := r.ca.Issue(fabricID, deviceNode)
	add.NOCValue, add.ICACValue = other.NOC, dm.Some(other.ICAC)
	r.response(r.invoke(r.pase, oc.ID, uint32(oc.CommandAddNOC), add, false), &nr)
	if nr.StatusCode != oc.NodeOperationalCertStatusInvalidPublicKey {
		t.Fatalf("AddNOC with another key: %v", nr.StatusCode)
	}
	// IsForUpdateNOC over PASE: INVALID_COMMAND (11.18.6.5).
	if st := status(r.invoke(r.pase, oc.ID, uint32(oc.CommandCSRRequest), &oc.CSRRequest{CSRNonce: nonce, IsForUpdateNOC: dm.Some(true)}, false)); st != im.InvalidCommand {
		t.Fatalf("CSR for update over PASE: %v", st)
	}
	// A malformed nonce: INVALID_COMMAND (11.18.6.1).
	if st := status(r.invoke(r.pase, oc.ID, uint32(oc.CommandAttestationRequest), &oc.AttestationRequest{AttestationNonce: []byte{1}}, false)); st != im.InvalidCommand {
		t.Fatalf("short nonce: %v", st)
	}
}

// After commissioning: ArmFailSafe over CASE while a window is open and the fail-safe is
// not armed is BusyWithOtherAdmin (11.10.7.2); the admin opens and revokes a basic window
// (11.19.8.2-3); RemoveFabric of the accessing fabric answers, then removes (11.18.6.12).
func TestSpecAfterCommissioning(t *testing.T) {
	r := newRig(t)
	r.commission()
	cs, err := r.caseSession()
	if err != nil {
		t.Fatal(err)
	}
	var done gc.CommissioningCompleteResponse
	r.response(r.invoke(cs, gc.ID, uint32(gc.CommandCommissioningComplete), &gc.CommissioningCompleteRequest{}, false), &done)
	if done.ErrorCode != gc.CommissioningErrorOK {
		t.Fatal(done.ErrorCode)
	}
	// The timed OpenBasicCommissioningWindow: without a Timed Request, NEEDS_TIMED_INTERACTION.
	open := &adm.OpenBasicCommissioningWindowRequest{CommissioningTimeout: 180}
	if st := status(r.invoke(cs, adm.ID, uint32(adm.CommandOpenBasicCommissioningWindow), open, false)); st != im.NeedsTimedInteraction {
		t.Fatalf("untimed open: %v", st)
	}
	if st := status(r.invoke(cs, adm.ID, uint32(adm.CommandOpenBasicCommissioningWindow), open, true)); st != im.Success || !r.devN.WindowOpen() {
		t.Fatalf("open: %v", st)
	}
	reps := r.read(cs, attr(0, adm.ID, uint32(adm.AttributeWindowStatus)), attr(0, adm.ID, uint32(adm.AttributeAdminFabricIndex)))
	if v, _ := tlv.Decode(reps[0].Data.Data); v[0].Uint != uint64(adm.CommissioningWindowStatusBasicWindowOpen) {
		t.Fatalf("WindowStatus %v", v)
	}
	if v, _ := tlv.Decode(reps[1].Data.Data); v[0].Uint != 1 {
		t.Fatalf("AdminFabricIndex %v", v)
	}
	var arm gc.ArmFailSafeResponse
	r.response(r.invoke(cs, gc.ID, uint32(gc.CommandArmFailSafe), &gc.ArmFailSafeRequest{ExpiryLengthSeconds: 60}, false), &arm)
	if arm.ErrorCode != gc.CommissioningErrorBusyWithOtherAdmin {
		t.Fatalf("ArmFailSafe over CASE with an open window: %v", arm.ErrorCode)
	}
	if st := status(r.invoke(cs, adm.ID, uint32(adm.CommandRevokeCommissioning), &adm.RevokeCommissioningRequest{}, true)); st != im.Success || r.devN.WindowOpen() {
		t.Fatalf("revoke: %v", st)
	}
	ib := r.invoke(cs, adm.ID, uint32(adm.CommandRevokeCommissioning), &adm.RevokeCommissioningRequest{}, true)
	if ib.Status == nil || ib.Status.Status.ClusterStatus.Or(0) != uint8(adm.StatusCodeWindowNotOpen) {
		t.Fatalf("revoke with no window: %+v", ib.Status)
	}
	// The ACL can be read and written by the admin, fabric-filtered (9.10.6.1).
	reps = r.read(cs, attr(0, ac.ID, uint32(ac.AttributeACL)))
	if v, _ := tlv.Decode(reps[0].Data.Data); len(v[0].Children) != 1 {
		t.Fatalf("ACL %v", v)
	}
	// RemoveFabric of the accessing fabric.
	var nr oc.NOCResponse
	r.response(r.invoke(cs, oc.ID, uint32(oc.CommandRemoveFabric), &oc.RemoveFabricRequest{FabricIndex: 1}, false), &nr)
	if nr.StatusCode != oc.NodeOperationalCertStatusOK || r.devN.Fabrics().Len() != 0 || cs.Active() && r.devN.Sessions().Find(cs.PeerSessionID()) != nil {
		t.Fatalf("RemoveFabric: %+v", nr)
	}
}

// 5.5.1 / CM100: the 20 failed PASE attempts are counted across responders of one window.
func TestSpecPASEFailuresCarried(t *testing.T) {
	r := newRig(t)
	for range 10 {
		if _, err := r.w.Pair(r.ctrl, r.dev, 1234); err == nil {
			t.Fatal("wrong passcode paired")
		}
	}
	r.pair() // success: the responder stops; the fail-safe then expires and a new one starts
	r.w.Clock.Advance(time.Minute)
	r.w.Run(time.Millisecond)
	for i := range 10 {
		if !r.devN.WindowOpen() {
			t.Fatalf("window closed after %d more failures", i)
		}
		if _, err := r.w.Pair(r.ctrl, r.dev, 1234); err == nil {
			t.Fatal("wrong passcode paired")
		}
	}
	if r.devN.WindowOpen() {
		t.Fatal("window open after 20 failed attempts")
	}
}

// A wildcard read of the whole root endpoint over PASE (what chip-tool's "read all" does):
// every cluster answers, nothing fails, reports fit in messages.
func TestSpecReadRootEndpoint(t *testing.T) {
	r := newRig(t)
	r.pair()
	b, _ := im.ReadRequest{AttributeRequests: []im.AttributePath{{Endpoint: dm.Some[uint16](0)}}, FabricFiltered: false}.Encode()
	c := r.ctrl.Request(r.pase, im.OpReadRequest, b)
	r.w.Run(time.Second)
	clusters := map[uint32]int{}
	for _, rep := range c.Reports() {
		for _, a := range rep.AttributeReports {
			if a.Status != nil {
				t.Fatalf("status %+v", a.Status)
			}
			clusters[a.Data.Path.Cluster.Or(0)]++
		}
	}
	if len(clusters) != 9 {
		t.Fatalf("%d clusters: %v", len(clusters), clusters)
	}
	_ = stacktest.Passcode
}

// RemoveFabric of the fabric pending under the fail-safe runs the full cleanup
// (11.10.7.2.2): the window stays open and answers PASE again.
func TestSpecRemovePendingFabricCleansUp(t *testing.T) {
	r := newRig(t)
	r.commission()
	var nr oc.NOCResponse
	r.response(r.invoke(r.pase, oc.ID, uint32(oc.CommandRemoveFabric), &oc.RemoveFabricRequest{FabricIndex: 1}, false), &nr)
	if nr.StatusCode != oc.NodeOperationalCertStatusOK || r.devN.Fabrics().Len() != 0 || r.devN.Root().FailSafe.Armed() {
		t.Fatalf("%+v", nr)
	}
	if !r.devN.WindowOpen() {
		t.Fatal("window closed")
	}
	if _, err := r.w.Pair(r.ctrl, r.dev, stacktest.Passcode); err != nil {
		t.Fatalf("PASE after removing the pending fabric: %v", err)
	}
}

// CSRRequest, AddTrustedRootCertificate and AddNOC need the fail-safe armed by the
// accessing fabric (CHIP IsFailSafeArmed(accessingFabric)): a CASE admin cannot use
// the fail-safe a PASE commissioner armed.
func TestSpecFailSafeOwner(t *testing.T) {
	r := newRig(t)
	r.commission()
	cs, err := r.caseSession()
	if err != nil {
		t.Fatal(err)
	}
	var done gc.CommissioningCompleteResponse
	r.response(r.invoke(cs, gc.ID, uint32(gc.CommandCommissioningComplete), &gc.CommissioningCompleteRequest{}, false), &done)
	if st := status(r.invoke(cs, adm.ID, uint32(adm.CommandOpenBasicCommissioningWindow), &adm.OpenBasicCommissioningWindowRequest{CommissioningTimeout: 180}, true)); st != im.Success {
		t.Fatal(st)
	}
	r.pair() // a second commissioner: the fail-safe is armed for fabric 0
	if !r.devN.Root().FailSafe.ArmedFor(0) {
		t.Fatal("PASE fail-safe")
	}
	nonce := make([]byte, 32)
	if st := status(r.invoke(cs, oc.ID, uint32(oc.CommandCSRRequest), &oc.CSRRequest{CSRNonce: nonce}, false)); st != im.FailsafeRequired {
		t.Fatalf("CSR over CASE on the PASE fail-safe: %v", st)
	}
	rcac, _ := r.ca.RCAC.EncodeTLV()
	if st := status(r.invoke(cs, oc.ID, uint32(oc.CommandAddTrustedRootCertificate), &oc.AddTrustedRootCertificateRequest{RootCACertificate: rcac}, false)); st != im.FailsafeRequired {
		t.Fatalf("root over CASE on the PASE fail-safe: %v", st)
	}
	if st := status(r.invoke(cs, oc.ID, uint32(oc.CommandAddNOC), &oc.AddNOCRequest{NOCValue: []byte{1}, IPKValue: make([]byte, 16), CaseAdminSubject: adminNode, AdminVendorId: adminVendor}, false)); st != im.FailsafeRequired {
		t.Fatalf("AddNOC over CASE on the PASE fail-safe: %v", st)
	}
	// The PASE commissioner itself may.
	if st := status(r.invoke(r.pase, oc.ID, uint32(oc.CommandCSRRequest), &oc.CSRRequest{CSRNonce: nonce}, false)); st != 0xFF {
		t.Fatalf("CSR over PASE: %v", st)
	}
}

// 11.10.7.4 SetRegulatoryConfig, as CHIP GeneralCommissioningCluster.cpp HandleSetRegulatoryConfig
// (TC_CGEN_2_4 step 19): a location outside the enum is a ValueOutsideRange response, a country
// code that is not two characters CONSTRAINT_ERROR.
func TestSpecSetRegulatoryConfigOutOfRange(t *testing.T) {
	r := newRig(t)
	r.pair()
	var resp gc.SetRegulatoryConfigResponse
	r.response(r.invoke(r.pase, gc.ID, uint32(gc.CommandSetRegulatoryConfig),
		&gc.SetRegulatoryConfigRequest{NewRegulatoryConfig: 3, CountryCode: "XX"}, false), &resp)
	if resp.ErrorCode != gc.CommissioningErrorValueOutsideRange {
		t.Errorf("ErrorCode %v, want ValueOutsideRange", resp.ErrorCode)
	}
	ib := r.invoke(r.pase, gc.ID, uint32(gc.CommandSetRegulatoryConfig),
		&gc.SetRegulatoryConfigRequest{NewRegulatoryConfig: gc.RegulatoryLocationTypeIndoor, CountryCode: "XXX"}, false)
	if status(ib) != im.ConstraintError {
		t.Errorf("3-character country code: %v", status(ib))
	}
}

// UpdateNOC preconditions in CHIP's order (OperationalCredentialsCluster.cpp HandleUpdateNOC;
// TC_OPCREDS_3_4 steps 4-9): no fail-safe FAILSAFE_REQUIRED, no CSR a MissingCsr response,
// a CSR for AddNOC CONSTRAINT_ERROR.
func TestSpecUpdateNOCPreconditions(t *testing.T) {
	r := newRig(t)
	cs := r.commissioned()
	upd := func() im.InvokeResponseIB {
		return r.invoke(cs, oc.ID, uint32(oc.CommandUpdateNOC), &oc.UpdateNOCRequest{NOCValue: []byte{0x15, 0x18}}, false)
	}
	if st := status(upd()); st != im.FailsafeRequired {
		t.Errorf("without fail-safe: %v", st)
	}
	var arm gc.ArmFailSafeResponse
	r.response(r.invoke(cs, gc.ID, uint32(gc.CommandArmFailSafe), &gc.ArmFailSafeRequest{ExpiryLengthSeconds: 900}, false), &arm)
	var resp oc.NOCResponse
	r.response(upd(), &resp)
	if resp.StatusCode != oc.NodeOperationalCertStatusMissingCsr {
		t.Errorf("without CSR: %v", resp.StatusCode)
	}
	var csr oc.CSRResponse
	r.response(r.invoke(cs, oc.ID, uint32(oc.CommandCSRRequest), &oc.CSRRequest{CSRNonce: make([]byte, 32)}, false), &csr)
	if st := status(upd()); st != im.ConstraintError {
		t.Errorf("after a CSR for AddNOC: %v", st)
	}
}

// 11.19.7.2: the fabric that opened the window is removed while it is open: AdminFabricIndex
// becomes null, AdminVendorId stays (CHIP CommissioningWindowManager::OnFabricRemoved;
// TC_CADMIN_1_25 step 29).
func TestSpecAdminFabricRemoved(t *testing.T) {
	r := newRig(t)
	cs := r.commissioned()
	if st := status(r.invoke(cs, adm.ID, uint32(adm.CommandOpenBasicCommissioningWindow), &adm.OpenBasicCommissioningWindowRequest{CommissioningTimeout: 180}, true)); st != im.Success {
		t.Fatal(st)
	}
	var nr oc.NOCResponse
	r.response(r.invoke(cs, oc.ID, uint32(oc.CommandRemoveFabric), &oc.RemoveFabricRequest{FabricIndex: 1}, false), &nr)
	if !r.devN.WindowOpen() {
		t.Fatal("window closed with the fabric")
	}
	r.pair()
	reps := r.read(r.pase, attr(0, adm.ID, uint32(adm.AttributeWindowStatus)), attr(0, adm.ID, uint32(adm.AttributeAdminFabricIndex)),
		attr(0, adm.ID, uint32(adm.AttributeAdminVendorId)))
	v := make([]tlv.Value, 3)
	for i := range v {
		d, _ := tlv.Decode(reps[i].Data.Data)
		v[i] = d[0]
	}
	if v[0].Uint != uint64(adm.CommissioningWindowStatusBasicWindowOpen) || v[1].Kind != tlv.KindNull || v[2].Kind == tlv.KindNull {
		t.Errorf("WindowStatus %v, AdminFabricIndex %v, AdminVendorId %v", v[0], v[1], v[2])
	}
}

// An ACL entry whose target cluster is 0xFFFFFFFF (null's encoding in a nullable cluster-id)
// is a CONSTRAINT_ERROR, not INVALID_DATA_TYPE (CHIP decodes it, then IsValid; TC_ACL_2_4 step 23).
func TestSpecACLWriteOutOfRangeTarget(t *testing.T) {
	r := newRig(t)
	cs := r.commissioned()
	w := tlv.NewWriter() // our encoder refuses the value, so the entry is written field by field
	w.StartArray(tlv.Anonymous())
	w.StartStruct(tlv.Anonymous())
	w.Uint(tlv.Context(1), uint64(ac.AccessControlEntryPrivilegeView))
	w.Uint(tlv.Context(2), uint64(ac.AccessControlEntryAuthModeCASE))
	w.Null(tlv.Context(3))
	w.StartArray(tlv.Context(4))
	w.StartStruct(tlv.Anonymous())
	w.Uint(tlv.Context(0), 0xFFFFFFFF)
	w.Null(tlv.Context(1))
	w.Null(tlv.Context(2))
	w.End()
	w.End()
	w.Uint(tlv.Context(254), 1)
	w.End()
	w.End()
	b, _ := w.Bytes()
	wb, _ := im.WriteRequest{WriteRequests: []im.AttributeData{{Path: attr(0, ac.ID, uint32(ac.AttributeACL)), Data: b}}}.Encode()
	c := r.ctrl.Request(cs, im.OpWriteRequest, wb)
	r.w.Run(time.Second)
	resp, err := im.DecodeWriteResponse(c.Last().Payload)
	if err != nil || len(resp.WriteResponses) == 0 || resp.WriteResponses[len(resp.WriteResponses)-1].Status.Status != im.ConstraintError {
		t.Fatalf("%+v %v", resp, err)
	}
}

// A list write as CHIP's legacy encoding (an empty list, then one append per entry; TC_ACL_2_6
// with forceLegacyListEncoding): Removed for the old entry, then one Added per append, nothing else
// (CHIP AppendItem is CreateEntry only).
func TestSpecACLAppendEvents(t *testing.T) {
	r := newRig(t)
	cs := r.commissioned()
	reps := r.read(cs, attr(0, ac.ID, uint32(ac.AttributeACL)))
	v, _ := tlv.Decode(reps[0].Data.Data)
	admin, _ := tlv.Encode([]tlv.Value{v[0].Children[0]})
	appendPath := attr(0, ac.ID, uint32(ac.AttributeACL))
	appendPath.ListIndex = dm.Some(dm.Null[uint16]())
	before := len(r.readEvents(cs, im.EventPath{Endpoint: dm.Some[uint16](0), Cluster: dm.Some(ac.ID)}))
	wb, _ := im.WriteRequest{WriteRequests: []im.AttributeData{
		{Path: attr(0, ac.ID, uint32(ac.AttributeACL)), Data: []byte{0x16, 0x18}},
		{Path: appendPath, Data: admin}, {Path: appendPath, Data: admin}}}.Encode()
	c := r.ctrl.Request(cs, im.OpWriteRequest, wb)
	r.w.Run(time.Second)
	c.Close()
	evs := r.readEvents(cs, im.EventPath{Endpoint: dm.Some[uint16](0), Cluster: dm.Some(ac.ID)})[before:]
	var types []ac.ChangeTypeEnum
	for _, e := range evs {
		var ch ac.AccessControlEntryChangedEvent
		eventFields(t, e.Data, &ch)
		types = append(types, ch.ChangeType)
	}
	if !slices.Equal(types, []ac.ChangeTypeEnum{ac.ChangeTypeRemoved, ac.ChangeTypeAdded, ac.ChangeTypeAdded}) {
		t.Errorf("events %v", types)
	}
}

// 9.2.11: ConfigurationVersion starts at 1, grows with ConfigurationChanged and keeps its value across a restart.
func TestSpecConfigurationVersion(t *testing.T) {
	r := newRig(t)
	if v := r.devN.Root().ConfigurationVersion(); v != 1 {
		t.Fatalf("at start %d", v)
	}
	if err := r.devN.ConfigurationChanged(); err != nil {
		t.Fatal(err)
	}
	_ = r.conn.Close()
	r.start()
	if v := r.devN.Root().ConfigurationVersion(); v != 2 {
		t.Errorf("after a change and a restart %d", v)
	}
}
