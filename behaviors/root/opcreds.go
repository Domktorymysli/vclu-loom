package root

import (
	"bytes"
	"errors"
	"io"

	"github.com/Domktorymysli/vclu-loom/access"
	"github.com/Domktorymysli/vclu-loom/cert"
	acl "github.com/Domktorymysli/vclu-loom/clusters/accesscontrol"
	oc "github.com/Domktorymysli/vclu-loom/clusters/operationalcredentials"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/fabric"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// operationalCredentials is the Operational Credentials cluster (11.18) without VID verification.
type operationalCredentials struct {
	version
	r    *Root
	info im.ClusterInfo
}

func newOperationalCredentials(r *Root) *operationalCredentials {
	c := &operationalCredentials{version: newVersion(r.cfg.Rand), r: r}
	c.info = im.ClusterInfo{ID: oc.ID, Revision: oc.Revision}
	for _, a := range oc.Attributes {
		c.info.Attributes = append(c.info.Attributes, attributeInfo(uint32(a.ID), a.Type, a.Access, a.Quality))
	}
	for _, m := range oc.Commands {
		switch m.ID {
		case oc.CommandSetVIDVerificationStatement, oc.CommandSignVIDVerificationRequest, oc.CommandSignVIDVerificationResponse:
			continue // VID verification (6.4.10) is not implemented
		}
		if m.Direction == "commandToServer" {
			c.info.Accepted = append(c.info.Accepted, commandInfo(uint32(m.ID), m.Access))
		} else {
			c.info.Generated = append(c.info.Generated, uint32(m.ID))
		}
	}
	return c
}

func (c *operationalCredentials) Info() *im.ClusterInfo { return &c.info }

// fabrics returns the fabrics a read shows: all, or only the accessing one when fabric-filtered.
func (c *operationalCredentials) fabrics(ctx *im.Context) []*fabric.Fabric {
	all := c.r.cfg.Fabrics.All()
	if !ctx.FabricFiltered {
		return all
	}
	var out []*fabric.Fabric
	for _, f := range all {
		if f.Index() == ctx.Fabric() {
			out = append(out, f)
		}
	}
	return out
}

func (c *operationalCredentials) Read(ctx *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	switch oc.AttributeID(attr) {
	case oc.AttributeNOCs:
		w.StartArray(t)
		for _, f := range c.fabrics(ctx) {
			if f.Index() != ctx.Fabric() { // NOC and ICAC are fabric-sensitive (7.6.5)
				onlyIndex(w, f.Index())
				continue
			}
			s := oc.NOCStruct{NOC: f.NOC(), FabricIndex: dm.FabricIndex(f.Index())}
			if icac := f.ICAC(); icac != nil {
				s.ICAC = dm.NonNull(icac)
			}
			if err := s.EncodeTLV(w, tlv.Anonymous()); err != nil {
				return err
			}
		}
		w.End()
	case oc.AttributeFabrics:
		w.StartArray(t)
		for _, f := range c.fabrics(ctx) {
			s := oc.FabricDescriptorStruct{RootPublicKey: f.RootPublicKey(), VendorID: dm.VendorID(f.VendorID()),
				FabricID: dm.FabricID(f.FabricID()), NodeID: dm.NodeID(f.NodeID()), Label: f.Label(), FabricIndex: dm.FabricIndex(f.Index())}
			if err := s.EncodeTLV(w, tlv.Anonymous()); err != nil {
				return err
			}
		}
		w.End()
	case oc.AttributeSupportedFabrics:
		w.Uint(t, fabric.DefaultMaxFabrics)
	case oc.AttributeCommissionedFabrics:
		w.Uint(t, uint64(c.r.cfg.Fabrics.Len()))
	case oc.AttributeTrustedRootCertificates:
		w.StartArray(t)
		for _, root := range c.roots() {
			w.OctetString(tlv.Anonymous(), root)
		}
		w.End()
	case oc.AttributeCurrentFabricIndex:
		w.Uint(t, uint64(ctx.Fabric()))
	default:
		return im.UnsupportedAttribute
	}
	return w.Err()
}

// onlyIndex writes a fabric-scoped struct of another fabric: its fabric-sensitive fields left out (7.6.5).
func onlyIndex(w *tlv.Writer, index uint8) {
	w.StartStruct(tlv.Anonymous())
	w.Uint(tlv.Context(0xFE), uint64(index))
	w.End()
}

// roots lists the trusted roots: those of the fabrics and the one added under the fail-safe.
func (c *operationalCredentials) roots() [][]byte {
	var out [][]byte
	for _, f := range c.r.cfg.Fabrics.All() {
		if !containsBytes(out, f.RCAC()) {
			out = append(out, f.RCAC())
		}
	}
	if p := c.r.pending.root; p != nil && !containsBytes(out, p) {
		out = append(out, p)
	}
	return out
}

func containsBytes(list [][]byte, b []byte) bool {
	for _, x := range list {
		if bytes.Equal(x, b) {
			return true
		}
	}
	return false
}

func (c *operationalCredentials) Write(*im.Context, uint32, im.ListOp, *tlv.Reader) error {
	return im.UnsupportedWrite
}

func nocResponse(status oc.NodeOperationalCertStatusEnum, index uint8) im.Response {
	resp := &oc.NOCResponse{StatusCode: status}
	if status == oc.NodeOperationalCertStatusOK {
		resp.FabricIndex = dm.Some(dm.FabricIndex(index))
	}
	return im.Response{Command: uint32(oc.CommandNOCResponse), Fields: resp}
}

func (c *operationalCredentials) Invoke(ctx *im.Context, cmd uint32, r *tlv.Reader) (im.Response, error) {
	switch oc.CommandID(cmd) {
	case oc.CommandAttestationRequest:
		return c.attestation(ctx, r)
	case oc.CommandCertificateChainRequest: // 11.18.6.3
		var req oc.CertificateChainRequest
		if err := im.DecodeFields(r, &req); err != nil {
			return im.Response{}, err
		}
		var der []byte
		switch req.CertificateType {
		case oc.CertificateChainTypeDACCertificate:
			der = c.r.cfg.Att.DAC
		case oc.CertificateChainTypePAICertificate:
			der = c.r.cfg.Att.PAI
		default:
			return im.Response{}, im.InvalidCommand
		}
		return im.Response{Command: uint32(oc.CommandCertificateChainResponse), Fields: &oc.CertificateChainResponse{Certificate: der}}, nil
	case oc.CommandCSRRequest:
		return c.csr(ctx, r)
	case oc.CommandAddTrustedRootCertificate:
		return c.addRoot(ctx, r)
	case oc.CommandAddNOC:
		return c.addNOC(ctx, r)
	case oc.CommandUpdateNOC:
		return c.updateNOC(ctx, r)
	case oc.CommandUpdateFabricLabel:
		return c.updateLabel(ctx, r)
	case oc.CommandRemoveFabric:
		return c.removeFabric(ctx, r)
	}
	return im.Response{}, im.UnsupportedCommand
}

// attestation is AttestationRequest (11.18.6.1) with the Attestation Information of 11.18.4.7.
func (c *operationalCredentials) attestation(ctx *im.Context, r *tlv.Reader) (im.Response, error) {
	var req oc.AttestationRequest
	if err := im.DecodeFields(r, &req); err != nil {
		return im.Response{}, err
	}
	if len(req.AttestationNonce) != cert.NonceSize || ctx.Session == nil {
		return im.Response{}, im.InvalidCommand
	}
	ts, _ := cert.ToEpoch(c.r.cfg.Now())
	elements, err := (&cert.AttestationElements{CertificationDeclaration: c.r.cfg.Att.CD,
		AttestationNonce: req.AttestationNonce, Timestamp: ts}).Encode()
	if err != nil || len(elements) > cert.RespMax {
		return im.Response{}, im.Failure
	}
	sig, err := c.r.cfg.Att.Key.Sign(cert.TBS(elements, ctx.Session.AttestationChallenge()))
	if err != nil {
		return im.Response{}, err
	}
	return im.Response{Command: uint32(oc.CommandAttestationResponse),
		Fields: &oc.AttestationResponse{AttestationElements: elements, AttestationSignature: sig}}, nil
}

// csr is CSRRequest (11.18.6.5) with the NOCSR Information of 11.18.4.9.
func (c *operationalCredentials) csr(ctx *im.Context, r *tlv.Reader) (im.Response, error) {
	var req oc.CSRRequest
	if err := im.DecodeFields(r, &req); err != nil {
		return im.Response{}, err
	}
	forUpdate := req.IsForUpdateNOC.Or(false)
	if len(req.CSRNonce) != cert.NonceSize || ctx.Session == nil {
		return im.Response{}, im.InvalidCommand
	}
	if forUpdate && ctx.Session.Kind() == session.PASE {
		return im.Response{}, im.InvalidCommand
	}
	fs := c.r.FailSafe
	if !fs.ArmedFor(ctx.Fabric()) { // armed by this fabric (CHIP IsFailSafeArmed(accessingFabric))
		return im.Response{}, im.FailsafeRequired
	}
	if fs.State().NOCInvoked() {
		return im.Response{}, im.ConstraintError
	}
	key, err := generateKey(c.r.cfg.Rand)
	if err != nil {
		return im.Response{}, err
	}
	csr, err := cert.NewCSR(key)
	if err != nil {
		return im.Response{}, err
	}
	elements, err := (&cert.NOCSRElements{CSR: csr, CSRNonce: req.CSRNonce}).Encode()
	if err != nil || len(elements) > cert.RespMax {
		return im.Response{}, im.Failure
	}
	sig, err := c.r.cfg.Att.Key.Sign(cert.TBS(elements, ctx.Session.AttestationChallenge()))
	if err != nil {
		return im.Response{}, err
	}
	c.r.pending.key, c.r.pending.keySess = key, ctx.Session // a new CSR replaces the previous key
	fs.SetCSRForUpdate(forUpdate)
	return im.Response{Command: uint32(oc.CommandCSRResponse),
		Fields: &oc.CSRResponse{NOCSRElements: elements, AttestationSignature: sig}}, nil
}

func generateKey(rd io.Reader) (*mcrypto.PrivateKey, error) {
	for range 16 {
		var d [32]byte
		if _, err := io.ReadFull(rd, d[:]); err != nil {
			return nil, err
		}
		if k, err := mcrypto.NewPrivateKey(d[:]); err == nil {
			return k, nil
		}
	}
	return nil, errors.New("root: no valid key from the random source")
}

// addRoot is AddTrustedRootCertificate (11.18.6.13).
func (c *operationalCredentials) addRoot(ctx *im.Context, r *tlv.Reader) (im.Response, error) {
	var req oc.AddTrustedRootCertificateRequest
	if err := im.DecodeFields(r, &req); err != nil {
		return im.Response{}, err
	}
	fs := c.r.FailSafe
	switch {
	case !fs.ArmedFor(ctx.Fabric()): // armed by this fabric (CHIP IsFailSafeArmed(accessingFabric))
		return im.Response{}, im.FailsafeRequired
	case fs.State().AddTrustedRoot, fs.State().NOCInvoked():
		return im.Response{}, im.ConstraintError
	}
	if err := cert.ValidateRCACTLV(req.RootCACertificate); err != nil {
		return im.Response{}, im.InvalidCommand
	}
	c.r.pending.root = bytes.Clone(req.RootCACertificate)
	fs.AddTrustedRootInvoked()
	c.bump()
	return im.Response{}, nil
}

// nocError maps a fabric.Table error of AddPending to a NOCResponse status (11.18.6.7.1-2).
func nocError(err error) oc.NodeOperationalCertStatusEnum {
	switch {
	case errors.Is(err, fabric.ErrExists):
		return oc.NodeOperationalCertStatusFabricConflict
	case errors.Is(err, fabric.ErrFull):
		return oc.NodeOperationalCertStatusTableFull
	case errors.Is(err, fabric.ErrKeyMismatch):
		return oc.NodeOperationalCertStatusInvalidPublicKey
	}
	return oc.NodeOperationalCertStatusInvalidNOC
}

// checkNOC applies the common validation of 11.18.6.7.1: the chain, the CSR key, the node ID range.
func (c *operationalCredentials) checkNOC(ctx *im.Context, root, noc, icac []byte) (oc.NodeOperationalCertStatusEnum, bool) {
	if c.r.pending.key == nil || c.r.pending.keySess != ctx.Session {
		return oc.NodeOperationalCertStatusMissingCsr, false
	}
	nc, err := cert.ParseTLV(noc)
	if err != nil {
		return oc.NodeOperationalCertStatusInvalidNOC, false
	}
	if !bytes.Equal(nc.PublicKey, c.r.pending.key.PublicKey()) {
		return oc.NodeOperationalCertStatusInvalidPublicKey, false
	}
	if err := cert.ValidateNOC(nc); err != nil {
		if id, err := nc.Subject.ID(); err == nil && (id == 0 || id > access.MaxOperationalNode) {
			return oc.NodeOperationalCertStatusInvalidNodeOpId, false
		}
		return oc.NodeOperationalCertStatusInvalidNOC, false
	}
	rc, err := cert.ParseTLV(root)
	if err != nil {
		return oc.NodeOperationalCertStatusInvalidNOC, false
	}
	var ic *cert.Cert
	if icac != nil {
		if ic, err = cert.ParseTLV(icac); err != nil {
			return oc.NodeOperationalCertStatusInvalidNOC, false
		}
	}
	if _, err := cert.VerifyOperational(rc, ic, nc, c.r.cfg.Fabrics.VerifyOptions()); err != nil {
		return oc.NodeOperationalCertStatusInvalidNOC, false
	}
	return oc.NodeOperationalCertStatusOK, true
}

// addNOC is AddNOC (11.18.6.8).
func (c *operationalCredentials) addNOC(ctx *im.Context, r *tlv.Reader) (im.Response, error) {
	var req oc.AddNOCRequest
	if err := im.DecodeFields(r, &req); err != nil {
		return im.Response{}, err
	}
	fs := c.r.FailSafe
	switch {
	case !fs.ArmedFor(ctx.Fabric()): // armed by this fabric (CHIP IsFailSafeArmed(accessingFabric))
		return im.Response{}, im.FailsafeRequired
	case fs.State().NOCInvoked(), fs.State().CSRForUpdate:
		return im.Response{}, im.ConstraintError
	}
	if len(req.IPKValue) != fabric.EpochKeySize {
		return im.Response{}, im.ConstraintError
	}
	if c.r.pending.root == nil {
		return nocResponse(oc.NodeOperationalCertStatusInvalidNOC, 0), nil
	}
	if c.r.cfg.Fabrics.Len() >= fabric.DefaultMaxFabrics {
		return nocResponse(oc.NodeOperationalCertStatusTableFull, 0), nil
	}
	icac, _ := req.ICACValue.Get()
	if st, ok := c.checkNOC(ctx, c.r.pending.root, req.NOCValue, icac); !ok {
		return nocResponse(st, 0), nil
	}
	admin := access.Entry{Privilege: access.Administer, AuthMode: access.CASE, Subjects: []uint64{uint64(req.CaseAdminSubject)}}
	admin.FabricIndex = 1 // any valid index: only the subject is checked here
	if validAdmin := admin.Validate() == nil; !validAdmin {
		return nocResponse(oc.NodeOperationalCertStatusInvalidAdminSubject, 0), nil
	}
	if req.AdminVendorId == 0 || req.AdminVendorId >= 0xFFF5 && req.AdminVendorId <= 0xFFFE {
		return im.Response{}, im.ConstraintError // reserved vendor IDs (Table 1)
	}
	f, err := c.r.cfg.Fabrics.AddPending(fabric.NewFabric{RCAC: c.r.pending.root, ICAC: icac, NOC: req.NOCValue,
		Key: c.r.pending.key, VendorID: uint16(req.AdminVendorId), IPK: req.IPKValue})
	if err != nil {
		return nocResponse(nocError(err), 0), nil
	}
	admin.FabricIndex = f.Index()
	if _, err := c.r.cfg.ACL.Create(admin); err != nil { // step 7
		c.r.cfg.Fabrics.Revert()
		return im.Response{}, im.ResourceExhausted
	}
	fs.AddNOCInvoked(f.Index()) // step 9
	if ctx.Session.Kind() == session.PASE {
		_ = ctx.Session.BindFabric(f.Index()) // step 10.a
		ctx.Subject.FabricIndex = f.Index()
	}
	c.r.acl.logChange(ctx, f.Index(), acl.ChangeTypeAdded, admin) // as CHIP: the admin entry is an Added change
	c.r.pending.key, c.r.pending.keySess = nil, nil
	c.bump()
	c.r.groupKeys.bump()
	if c.r.OnFabricsChanged != nil {
		c.r.OnFabricsChanged()
	}
	return nocResponse(oc.NodeOperationalCertStatusOK, f.Index()), nil
}

// updateNOC is UpdateNOC (11.18.6.9): the preconditions; the fabric table has no
// pending update yet, so a valid update is refused (CONFORMANCE.md).
func (c *operationalCredentials) updateNOC(ctx *im.Context, r *tlv.Reader) (im.Response, error) {
	var req oc.UpdateNOCRequest
	if err := im.DecodeFields(r, &req); err != nil {
		return im.Response{}, err
	}
	fs := c.r.FailSafe
	st := fs.State()
	switch {
	case !fs.ArmedFor(ctx.Fabric()): // armed by this fabric (CHIP IsFailSafeArmed(accessingFabric))
		return im.Response{}, im.FailsafeRequired
	case st.NOCInvoked():
		return im.Response{}, im.ConstraintError
	case c.r.pending.key == nil: // CHIP order: MissingCsr before the CSR's purpose
		return nocResponse(oc.NodeOperationalCertStatusMissingCsr, 0), nil
	case st.AddTrustedRoot, !st.CSRForUpdate:
		return im.Response{}, im.ConstraintError
	}
	f := c.r.cfg.Fabrics.Get(ctx.Fabric())
	if f == nil {
		return nocResponse(oc.NodeOperationalCertStatusInvalidNOC, 0), nil
	}
	icac, _ := req.ICACValue.Get()
	if st, ok := c.checkNOC(ctx, f.RCAC(), req.NOCValue, icac); !ok {
		return nocResponse(st, 0), nil
	}
	return im.Response{}, im.Failure
}

// updateLabel is UpdateFabricLabel (11.18.6.11).
func (c *operationalCredentials) updateLabel(ctx *im.Context, r *tlv.Reader) (im.Response, error) {
	var req oc.UpdateFabricLabelRequest
	if err := im.DecodeFields(r, &req); err != nil {
		return im.Response{}, err
	}
	if len(req.Label) > fabric.MaxLabelLength {
		return im.Response{}, im.ConstraintError
	}
	for _, f := range c.r.cfg.Fabrics.All() {
		if f.Index() != ctx.Fabric() && req.Label != "" && f.Label() == req.Label {
			return nocResponse(oc.NodeOperationalCertStatusLabelConflict, 0), nil
		}
	}
	if set := c.r.cfg.Fabrics.SetLabel(ctx.Fabric(), req.Label) == nil; !set {
		return nocResponse(oc.NodeOperationalCertStatusInvalidFabricIndex, 0), nil
	}
	c.bump()
	return nocResponse(oc.NodeOperationalCertStatusOK, ctx.Fabric()), nil
}

// RemoveFabric removes a fabric as the RemoveFabric command does (11.18.6.12), for the
// application (a "remove" button); on the loop. An unknown index is fabric.ErrNotFound.
func (r *Root) RemoveFabric(index uint8) error {
	if r.cfg.Fabrics.Get(index) == nil {
		return fabric.ErrNotFound
	}
	return r.removeFabric(index)
}

// removeFabric records Leave (11.1.6.3), then drops the fabric with its data and sessions.
func (r *Root) removeFabric(index uint8) error {
	r.leave(index)
	if fs := r.FailSafe; fs.ArmedFor(index) {
		fs.Expire() // full cleanup (11.10.7.2.2): reverts a pending fabric, restarts PASE in an open window
	}
	err := r.cfg.Fabrics.Remove(index) // OnRemove: subscriptions, events, resumption, ACL, group keys, scenes
	r.cfg.Sessions.CloseFabric(index)
	if errors.Is(err, fabric.ErrNotFound) {
		err = nil // a pending fabric the fail-safe expiry reverted
	}
	return err
}

// removeFabric is RemoveFabric (11.18.6.12). Removing the accessing fabric answers
// first and removes after (its session closes with it).
func (c *operationalCredentials) removeFabric(ctx *im.Context, r *tlv.Reader) (im.Response, error) {
	var req oc.RemoveFabricRequest
	if err := im.DecodeFields(r, &req); err != nil {
		return im.Response{}, err
	}
	index := uint8(req.FabricIndex)
	if c.r.cfg.Fabrics.Get(index) == nil {
		return nocResponse(oc.NodeOperationalCertStatusInvalidFabricIndex, 0), nil
	}
	remove := func() { _ = c.r.removeFabric(index) }
	if index == ctx.Fabric() {
		ctx.After(remove)
	} else {
		remove()
	}
	return nocResponse(oc.NodeOperationalCertStatusOK, index), nil
}
