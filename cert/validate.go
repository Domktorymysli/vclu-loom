package cert

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"github.com/Domktorymysli/vclu-loom/mcrypto"
)

// ValidityResult is the outcome of comparing a certificate's validity period with the effective time.
type ValidityResult uint8

const (
	Valid ValidityResult = iota
	NotYetValid
	Expired
	NotExpiredAtLastKnownGood
	ExpiredAtLastKnownGood
	TimeUnknown
)

// ValidityPolicy decides what a validity result means; depth 0 is the certificate being
// validated, higher depths its issuers (spec 3.5.6 lets a Node choose this policy).
type ValidityPolicy func(c *Cert, depth int, r ValidityResult) error

// DefaultPolicy rejects only what a trusted current time shows; Last Known Good Time and an
// unknown time are accepted (as connectedhomeip's default).
func DefaultPolicy(_ *Cert, _ int, r ValidityResult) error {
	switch r {
	case NotYetValid:
		return ErrNotYetValid
	case Expired:
		return ErrExpired
	}
	return nil
}

// StrictPolicy also rejects an unknown time and expiry at Last Known Good Time.
func StrictPolicy(c *Cert, depth int, r ValidityResult) error {
	switch r {
	case TimeUnknown, ExpiredAtLastKnownGood:
		return ErrExpired
	}
	return DefaultPolicy(c, depth, r)
}

// LastKnownGoodPolicy treats Last Known Good Time as the current time for not-after (spec
// 3.5.6.1) and accepts an unknown time.
func LastKnownGoodPolicy(c *Cert, depth int, r ValidityResult) error {
	if r == ExpiredAtLastKnownGood {
		return ErrExpired
	}
	return DefaultPolicy(c, depth, r)
}

// VerifyOptions is the validation context. The zero value checks nothing beyond the chain and
// enforces no expiry: CASE and AddNOC callers must set Now or LastKnownGood (spec 3.5.6) and
// choose a Policy on purpose.
type VerifyOptions struct {
	// Now is a trusted current time; zero when unknown (spec 3.5.6).
	Now time.Time
	// LastKnownGood is used when Now is zero; it can only show expiry (spec 3.5.6.1).
	LastKnownGood time.Time
	// Policy defaults to DefaultPolicy.
	Policy ValidityPolicy
	// KeyUsage and KeyPurposes the end certificate must allow; Type it must have.
	KeyUsage    KeyUsage
	KeyPurposes []KeyPurpose
	Type        Type
}

func (o *VerifyOptions) validity(c *Cert) ValidityResult {
	epoch := matterEpoch.Unix()
	switch {
	case !o.Now.IsZero():
		now := o.Now.Unix() - epoch
		if now < int64(c.NotBefore) {
			return NotYetValid
		}
		if c.NotAfter != 0 && now > int64(c.NotAfter) {
			return Expired
		}
		return Valid
	case !o.LastKnownGood.IsZero():
		if c.NotAfter != 0 && o.LastKnownGood.Unix()-epoch > int64(c.NotAfter) {
			return ExpiredAtLastKnownGood
		}
		return NotExpiredAtLastKnownGood
	}
	return TimeUnknown
}

// Limits that keep path search small: an operational path is NOC → (ICAC) → RCAC (spec 6.4.5).
const (
	MaxSetSize   = 10
	maxPathDepth = 2
)

// Set is a certificate pool for path building, like connectedhomeip's ChipCertificateSet.
type Set struct {
	certs   []*Cert
	trusted []bool
}

// Add puts a certificate in the set; trustAnchor marks it as a trusted root. Certificates
// without both key identifiers cannot take part in path building and are refused.
func (s *Set) Add(c *Cert, trustAnchor bool) error {
	if c.SubjectKeyID() == nil || c.AuthorityKeyID() == nil {
		return fmt.Errorf("%w: key identifiers missing", ErrInvalid)
	}
	if _, err := c.TBS(); err != nil {
		return err
	}
	for i, o := range s.certs {
		if s.trusted[i] == trustAnchor && bytes.Equal(o.tbs, c.tbs) && bytes.Equal(o.Signature, c.Signature) {
			return nil
		}
	}
	if len(s.certs) == MaxSetSize {
		return ErrTooLarge
	}
	s.certs = append(s.certs, c)
	s.trusted = append(s.trusted, trustAnchor)
	return nil
}

// Len is the number of certificates in the set.
func (s *Set) Len() int { return len(s.certs) }

// Cert returns the i-th certificate in the order added.
func (s *Set) Cert(i int) *Cert { return s.certs[i] }

// Find returns the first certificate with the given subject (and key identifier, when not
// nil) that validates to a trust anchor, and that anchor.
func (s *Set) Find(subject DN, keyID []byte, opts VerifyOptions) (c, anchor *Cert, err error) {
	return s.find(subject, keyID, &opts, 0)
}

// Validate checks c and builds a path from it to a trust anchor in the set, which it returns.
func (s *Set) Validate(c *Cert, opts VerifyOptions) (anchor *Cert, err error) {
	return s.validate(c, s.isTrusted(c), &opts, 0)
}

func (s *Set) isTrusted(c *Cert) bool {
	for i, o := range s.certs {
		if o == c {
			return s.trusted[i]
		}
	}
	return false
}

func (s *Set) find(subject DN, keyID []byte, o *VerifyOptions, depth int) (*Cert, *Cert, error) {
	err := ErrCANotFound
	for i, c := range s.certs {
		if (subject != nil && !c.Subject.Equal(subject)) || (keyID != nil && !bytes.Equal(c.SubjectKeyID(), keyID)) {
			continue
		}
		var anchor *Cert
		if anchor, err = s.validate(c, s.trusted[i], o, depth); err == nil {
			return c, anchor, nil
		}
	}
	return nil, nil, err
}

// validate is ChipCertificateSet::ValidateCert (CHIPCertificateSet.cpp) on Go types.
func (s *Set) validate(c *Cert, trusted bool, o *VerifyOptions, depth int) (*Cert, error) {
	t, err := c.Type()
	if err != nil {
		return nil, err
	}
	if c.criticalFuture() {
		return nil, fmt.Errorf("%w: critical extension not understood", ErrUsage)
	}
	if depth > 0 {
		isCA, pathLen, _ := c.BasicConstraints()
		ku, hasKU := c.KeyUsage()
		switch {
		case !isCA:
			return nil, fmt.Errorf("%w: issuer is not a CA", ErrUsage)
		case !hasKU || ku&KeyCertSign == 0:
			return nil, fmt.Errorf("%w: issuer cannot sign certificates", ErrUsage)
		case t != TypeICA && t != TypeRoot:
			return nil, fmt.Errorf("%w: issuer is %v", ErrWrongType, t)
		case pathLen >= 0 && depth > pathLen+1:
			return nil, ErrPathLen
		}
	} else {
		ku, hasKU := c.KeyUsage()
		switch {
		case o.KeyUsage != 0 && (!hasKU || ku&o.KeyUsage != o.KeyUsage):
			return nil, fmt.Errorf("%w: key usage", ErrUsage)
		case len(o.KeyPurposes) > 0 && !c.hasPurposes(o.KeyPurposes):
			return nil, fmt.Errorf("%w: key purposes", ErrUsage)
		case o.Type != TypeNotSpecified && t != o.Type:
			return nil, fmt.Errorf("%w: %v, want %v", ErrWrongType, t, o.Type)
		}
	}
	policy := o.Policy
	if policy == nil {
		policy = DefaultPolicy
	}
	if err := policy(c, depth, o.validity(c)); err != nil {
		return nil, err
	}
	if trusted {
		return c, nil
	}
	if c.SelfSigned() {
		return nil, ErrNotTrusted
	}
	if depth >= len(s.certs) || depth >= maxPathDepth {
		return nil, fmt.Errorf("%w: path too long", ErrCANotFound)
	}
	ca, anchor, err := s.find(c.Issuer, c.AuthorityKeyID(), o, depth+1)
	if err != nil {
		return nil, fmt.Errorf("%w (%w)", ErrCANotFound, err)
	}
	if err := c.VerifySignature(ca.PublicKey); err != nil {
		return nil, err
	}
	return anchor, nil
}

// criticalFuture reports whether a future extension is marked critical (spec 6.5.11.6).
func (c *Cert) criticalFuture() bool {
	for _, e := range c.Extensions {
		if e.Kind == ExtFuture {
			if _, critical, err := parseFutureExtension(e.Raw); err != nil || critical {
				return true
			}
		}
	}
	return false
}

func (c *Cert) hasPurposes(want []KeyPurpose) bool {
	have := c.KeyPurposes()
	for _, w := range want {
		found := false
		for _, h := range have {
			found = found || h == w
		}
		if !found {
			return false
		}
	}
	return true
}

// VerifySignature checks the certificate's signature with the issuer's public key.
func (c *Cert) VerifySignature(issuerKey []byte) error {
	tbs, err := c.TBS()
	if err != nil {
		return err
	}
	if !mcrypto.Verify(issuerKey, tbs, c.Signature) {
		return ErrSignature
	}
	return nil
}

// checkCA applies the extension rules shared by RCAC and ICAC (spec 6.5.12).
func (c *Cert) checkCA() error {
	isCA, _, ok := c.BasicConstraints()
	if !ok || !isCA {
		return fmt.Errorf("%w: CA without is-ca", ErrUsage)
	}
	ku, ok := c.KeyUsage()
	if !ok || ku&(KeyCertSign|CRLSign) != KeyCertSign|CRLSign || ku&^(KeyCertSign|CRLSign|DigitalSignature) != 0 {
		return fmt.Errorf("%w: CA key usage", ErrUsage)
	}
	if c.KeyPurposes() != nil {
		return fmt.Errorf("%w: CA with extended key usage", ErrUsage)
	}
	return c.checkCommon()
}

func (c *Cert) checkCommon() error {
	if c.SubjectKeyID() == nil || c.AuthorityKeyID() == nil {
		return fmt.Errorf("%w: key identifier missing", ErrInvalid)
	}
	if c.criticalFuture() {
		return fmt.Errorf("%w: critical extension not understood", ErrUsage)
	}
	return nil
}

func (c *Cert) requireType(want Type) error {
	t, err := c.Type()
	if err != nil {
		return err
	}
	if t != want {
		return fmt.Errorf("%w: %v, want %v", ErrWrongType, t, want)
	}
	return nil
}

// ValidateRCAC applies the RCAC rules of spec 6.5.6.3 and 6.5.12 and checks the self-signature.
func ValidateRCAC(c *Cert) error {
	if err := c.requireType(TypeRoot); err != nil {
		return err
	}
	if err := c.checkCA(); err != nil {
		return err
	}
	if !bytes.Equal(c.SubjectKeyID(), c.AuthorityKeyID()) || !c.Issuer.Equal(c.Subject) {
		return fmt.Errorf("%w: RCAC is not self-issued", ErrInvalid)
	}
	return c.VerifySignature(c.PublicKey)
}

// ValidateICAC applies the ICAC rules of spec 6.5.6.3 and 6.5.12.
func ValidateICAC(c *Cert) error {
	if err := c.requireType(TypeICA); err != nil {
		return err
	}
	return c.checkCA()
}

// ValidateNOC applies the NOC rules of spec 6.5.6.3 and 6.5.12.
func ValidateNOC(c *Cert) error {
	if err := c.requireType(TypeNode); err != nil {
		return err
	}
	if isCA, _, ok := c.BasicConstraints(); !ok || isCA {
		return fmt.Errorf("%w: NOC must have is-ca false", ErrUsage)
	}
	if ku, ok := c.KeyUsage(); !ok || ku != DigitalSignature {
		return fmt.Errorf("%w: NOC key usage", ErrUsage)
	}
	kp := c.KeyPurposes()
	if len(kp) != 2 || !c.hasPurposes([]KeyPurpose{ServerAuth, ClientAuth}) {
		return fmt.Errorf("%w: NOC extended key usage", ErrUsage)
	}
	return c.checkCommon()
}

// ValidateRCACTLV parses a Matter TLV certificate and applies ValidateRCAC.
func ValidateRCACTLV(b []byte) error {
	c, err := ParseTLV(b)
	if err != nil {
		return err
	}
	return ValidateRCAC(c)
}

// Operational is the identity a verified NOC chain carries (spec 6.4.3).
type Operational struct {
	NodeID, FabricID uint64
	CATs             []uint32
	PublicKey        []byte // NOC key
	RootPublicKey    []byte // RCAC key, input of the compressed fabric ID
	RCAC, ICAC, NOC  *Cert
}

// VerifyOperational validates RCAC → (ICAC) → NOC: the per-type rules, the path with
// signatures and validity, and fabric ID consistency (spec 6.5.6.3). icac may be nil.
// Expiry is enforced only as opts asks; see VerifyOptions.
func VerifyOperational(rcac, icac, noc *Cert, opts VerifyOptions) (*Operational, error) {
	if err := ValidateRCAC(rcac); err != nil {
		return nil, fmt.Errorf("RCAC: %w", err)
	}
	if err := ValidateNOC(noc); err != nil {
		return nil, fmt.Errorf("NOC: %w", err)
	}
	var s Set
	if err := s.Add(rcac, true); err != nil {
		return nil, err
	}
	if icac != nil {
		if err := ValidateICAC(icac); err != nil {
			return nil, fmt.Errorf("ICAC: %w", err)
		}
		if err := s.Add(icac, false); err != nil {
			return nil, err
		}
	}
	if err := s.Add(noc, false); err != nil {
		return nil, err
	}
	opts.KeyUsage = DigitalSignature
	opts.KeyPurposes = []KeyPurpose{ServerAuth, ClientAuth}
	opts.Type = TypeNode
	anchor, err := s.Validate(noc, opts)
	if err != nil {
		return nil, err
	}
	if anchor != rcac {
		return nil, ErrNotTrusted
	}
	if icac != nil && (!noc.Issuer.Equal(icac.Subject) || !icac.Issuer.Equal(rcac.Subject)) {
		return nil, fmt.Errorf("%w: chain skips the ICAC", ErrCANotFound)
	}
	id, err := noc.Subject.ID()
	if err != nil {
		return nil, err
	}
	fabric, err := noc.Subject.FabricID()
	if err != nil {
		return nil, err
	}
	for _, ca := range []*Cert{icac, rcac} {
		if ca == nil {
			continue
		}
		f, err := ca.Subject.FabricID()
		if err == nil && f != fabric {
			return nil, fmt.Errorf("%w: fabric ID %X differs from the NOC's %X", ErrWrongDN, f, fabric)
		}
		if err != nil && !errors.Is(err, ErrNotFound) {
			return nil, err
		}
	}
	cats, err := noc.Subject.CATs()
	if err != nil {
		return nil, err
	}
	return &Operational{
		NodeID: id, FabricID: fabric, CATs: cats,
		PublicKey: noc.PublicKey, RootPublicKey: rcac.PublicKey,
		RCAC: rcac, ICAC: icac, NOC: noc,
	}, nil
}
