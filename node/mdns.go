package node

import (
	"crypto/rand"
	"io"

	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/mdns"
)

// MDNS is an Advertiser over an mdns.Responder: _matterc._udp while a commissioning
// window is open (4.3.1), one _matter._tcp per fabric from AddNOC on (4.3.2;
// 11.18.6.8 step 6: the record reflects the new identity at once).
type MDNS struct {
	r    *mdns.Responder
	port uint16
	rnd  io.Reader
	comm *mdns.Registration
	ops  map[[2]uint64]*mdns.Registration
}

// NewMDNS advertises on r for a node listening on port; rnd picks instance names (nil: crypto/rand).
func NewMDNS(r *mdns.Responder, port uint16, rnd io.Reader) *MDNS {
	if rnd == nil {
		rnd = rand.Reader
	}
	return &MDNS{r: r, port: port, rnd: rnd, ops: map[[2]uint64]*mdns.Registration{}}
}

// Commissionable publishes or updates the commissionable record (4.3.1.3 subtypes, 4.3.1.4-12 TXT).
func (m *MDNS) Commissionable(c Commissionable) error {
	txt := mdns.CommissionableTXT{LongDiscriminator: c.Discriminator, VendorID: dm.Some(c.VendorID),
		ProductID: dm.Some(c.ProductID), CommissioningMode: c.Mode}
	if c.DeviceType != 0 {
		txt.DeviceType = dm.Some(c.DeviceType)
	}
	s, err := mdns.CommissionableService(mdns.CommissionableParams{Port: m.port, TXT: txt}, m.rnd)
	if err != nil {
		return err
	}
	if m.comm != nil {
		s.Instance = m.comm.Instance() // the same instance while the node stays commissionable
		return m.comm.Update(s)
	}
	m.comm, err = m.r.Add(s)
	return err
}

// StopCommissionable withdraws the commissionable record with a goodbye.
func (m *MDNS) StopCommissionable() {
	if m.comm != nil {
		m.comm.Remove()
		m.comm = nil
	}
}

// Operational publishes the record of one fabric (4.3.2.1 name, 4.3.2.5 _I subtype).
func (m *MDNS) Operational(cfid, nodeID uint64) error {
	k := [2]uint64{cfid, nodeID}
	if m.ops[k] != nil {
		return nil
	}
	reg, err := m.r.Add(mdns.OperationalService(cfid, nodeID, m.port, mdns.CommonTXT{}))
	if err != nil {
		return err
	}
	m.ops[k] = reg
	return nil
}

// StopOperational withdraws a fabric's record (RemoveFabric, a reverted AddNOC).
func (m *MDNS) StopOperational(cfid, nodeID uint64) {
	k := [2]uint64{cfid, nodeID}
	if reg := m.ops[k]; reg != nil {
		reg.Remove()
		delete(m.ops, k)
	}
}
