package controller

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/Domktorymysli/vclu-loom/cert"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/storage"
)

// Operational node IDs (spec 2.5.5.1): 0x0000_0000_0000_0001 to 0xFFFF_FFEF_FFFF_FFFF.
const (
	minOperationalNodeID = 0x0000_0000_0000_0001
	maxOperationalNodeID = 0xFFFF_FFEF_FFFF_FFFF
)

const keyCA = "ctrl-ca"

// ca is the controller's certificate authority: a root and optionally an intermediate,
// issuing NOCs for commissioned nodes and the controller itself (6.4, 6.5), as
// connectedhomeip ExampleOperationalCredentialsIssuer.
type ca struct {
	rootKey, icaKey *mcrypto.PrivateKey
	rcac, icac      *cert.Cert
	fabricID        uint64
	ipk             []byte // the epoch key of group key set 0 sent in AddNOC (4.14.2.6.1)
	rnd             io.Reader
	now             func() time.Time
}

type caRecord struct {
	RootKey  []byte `json:"root_key"`
	ICAKey   []byte `json:"ica_key,omitempty"`
	RCAC     []byte `json:"rcac"`
	ICAC     []byte `json:"icac,omitempty"`
	FabricID uint64 `json:"fabric_id"`
	IPK      []byte `json:"ipk"`
}

// notBefore backdates issued certificates a day for clock skew; nothing expires (6.5.6: no
// well-defined expiration), as devices without real time check against Last Known Good Time.
func (c *ca) template(subject, issuer cert.DN) (cert.Template, error) {
	serial := make([]byte, 8)
	if _, err := io.ReadFull(c.rnd, serial); err != nil {
		return cert.Template{}, err
	}
	serial[0] &= 0x7F
	serial[0] |= 0x01
	nb, ok := cert.ToEpoch(c.now().Add(-24 * time.Hour))
	if !ok {
		nb = 0
	}
	return cert.Template{SerialNumber: serial, NotBefore: nb, Subject: subject, Issuer: issuer}, nil
}

// newCA makes a root (RCAC ID random) and, unless rootOnly, an intermediate.
func newCA(fabricID uint64, rootOnly bool, rnd io.Reader, now func() time.Time) (*ca, error) {
	c := &ca{fabricID: fabricID, rnd: rnd, now: now, ipk: make([]byte, 16)}
	if _, err := io.ReadFull(rnd, c.ipk); err != nil {
		return nil, err
	}
	var err error
	if c.rootKey, err = mcrypto.GenerateKey(); err != nil {
		return nil, err
	}
	id, err := randomUint64(rnd)
	if err != nil {
		return nil, err
	}
	root := cert.DN{{Tag: cert.AttrMatterRCACID, Value: id}}
	t, err := c.template(root, root)
	if err != nil {
		return nil, err
	}
	if c.rcac, err = cert.NewRCAC(t, c.rootKey); err != nil {
		return nil, err
	}
	if rootOnly {
		return c, nil
	}
	if c.icaKey, err = mcrypto.GenerateKey(); err != nil {
		return nil, err
	}
	ica := cert.DN{{Tag: cert.AttrMatterICACID, Value: id + 1}}
	if t, err = c.template(ica, root); err != nil {
		return nil, err
	}
	c.icac, err = cert.NewICAC(t, c.icaKey.PublicKey(), c.rootKey)
	return c, err
}

func (c *ca) save(s storage.Store) error {
	rec := caRecord{RootKey: c.rootKey.Bytes(), FabricID: c.fabricID, IPK: c.ipk}
	var err error
	if rec.RCAC, err = c.rcac.EncodeTLV(); err != nil {
		return err
	}
	if c.icac != nil {
		rec.ICAKey = c.icaKey.Bytes()
		if rec.ICAC, err = c.icac.EncodeTLV(); err != nil {
			return err
		}
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	clear(rec.RootKey)
	clear(rec.ICAKey)
	return s.Set(keyCA, b)
}

// loadCA reads the authority; storage.ErrNotFound when there is none yet.
func loadCA(s storage.Store, rnd io.Reader, now func() time.Time) (*ca, error) {
	b, err := s.Get(keyCA)
	if err != nil {
		return nil, err
	}
	var rec caRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, fmt.Errorf("controller: CA record: %w", err)
	}
	defer clear(rec.RootKey)
	defer clear(rec.ICAKey)
	if len(rec.IPK) != 16 {
		return nil, fmt.Errorf("controller: CA record: IPK of %d bytes", len(rec.IPK))
	}
	c := &ca{fabricID: rec.FabricID, rnd: rnd, now: now, ipk: rec.IPK}
	if c.rootKey, err = mcrypto.NewPrivateKey(rec.RootKey); err != nil {
		return nil, fmt.Errorf("controller: CA root key: %w", err)
	}
	if c.rcac, err = cert.ParseTLV(rec.RCAC); err != nil {
		return nil, fmt.Errorf("controller: RCAC: %w", err)
	}
	if len(rec.ICAC) > 0 {
		if c.icaKey, err = mcrypto.NewPrivateKey(rec.ICAKey); err != nil {
			return nil, fmt.Errorf("controller: CA intermediate key: %w", err)
		}
		if c.icac, err = cert.ParseTLV(rec.ICAC); err != nil {
			return nil, fmt.Errorf("controller: ICAC: %w", err)
		}
	}
	return c, nil
}

// chain is an operational certificate chain in Matter TLV form.
type chain struct {
	RCAC, ICAC, NOC []byte // ICAC nil without an intermediate
}

// issue signs a NOC for nodeID over publicKey (6.4.6.2 step: the commissioner's CA).
func (c *ca) issue(nodeID uint64, publicKey []byte, cats ...uint32) (chain, error) {
	if nodeID < minOperationalNodeID || nodeID > maxOperationalNodeID {
		return chain{}, fmt.Errorf("controller: node ID %#x is not operational", nodeID)
	}
	if err := mcrypto.ValidatePublicKey(publicKey); err != nil {
		return chain{}, err
	}
	subject := cert.DN{{Tag: cert.AttrMatterNodeID, Value: nodeID}, {Tag: cert.AttrMatterFabricID, Value: c.fabricID}}
	for _, cat := range cats {
		subject = append(subject, cert.Attr{Tag: cert.AttrMatterNOCCAT, Value: uint64(cat)})
	}
	issuer, key := c.rcac.Subject, c.rootKey
	if c.icac != nil {
		issuer, key = c.icac.Subject, c.icaKey
	}
	t, err := c.template(subject, issuer)
	if err != nil {
		return chain{}, err
	}
	noc, err := cert.NewNOC(t, publicKey, key)
	if err != nil {
		return chain{}, err
	}
	var ch chain
	if ch.RCAC, err = c.rcac.EncodeTLV(); err != nil {
		return chain{}, err
	}
	if c.icac != nil {
		if ch.ICAC, err = c.icac.EncodeTLV(); err != nil {
			return chain{}, err
		}
	}
	ch.NOC, err = noc.EncodeTLV()
	return ch, err
}

func randomUint64(r io.Reader) (uint64, error) {
	var b [8]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(b[:]), nil
}

// randomNodeID draws an operational node ID not taken (ExampleOperationalCredentialsIssuer
// GetRandomOperationalNodeId).
func randomNodeID(r io.Reader, taken func(uint64) bool) (uint64, error) {
	for range 64 {
		v, err := randomUint64(r)
		if err != nil {
			return 0, err
		}
		if v >= minOperationalNodeID && v <= maxOperationalNodeID && !taken(v) {
			return v, nil
		}
	}
	return 0, errors.New("controller: no free node ID")
}
