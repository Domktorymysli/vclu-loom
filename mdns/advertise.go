package mdns

import (
	"io"

	"github.com/Domktorymysli/vclu-loom/dm"
)

// CommissionableParams describe a commissionable node advertisement (spec 4.3.1).
type CommissionableParams struct {
	// Instance is the instance label; empty picks a random 64-bit one.
	Instance string
	Port     uint16
	TXT      CommissionableTXT
	// ShortDiscriminator overrides the upper 4 bits of the long discriminator.
	ShortDiscriminator dm.Optional[uint8]
}

// CommissionableService builds the _matterc._udp service with its subtypes
// (spec 4.3.1.3): _L, _S, _V when VP is set, _T when DT is set, _CM unless CM=0.
// A name conflict picks a new random instance (spec 4.3.1).
func CommissionableService(p CommissionableParams, rnd io.Reader) (Service, error) {
	inst := p.Instance
	if inst == "" {
		var err error
		if inst, err = NewCommissionableInstanceName(rnd); err != nil {
			return Service{}, err
		}
	}
	short := uint64(p.ShortDiscriminator.Or(uint8(p.TXT.LongDiscriminator >> 8)))
	filters := []Filter{
		{FilterLongDiscriminator, uint64(p.TXT.LongDiscriminator)},
		{FilterShortDiscriminator, short},
	}
	if v, ok := p.TXT.VendorID.Get(); ok {
		filters = append(filters, Filter{FilterVendorID, uint64(v)})
	}
	if v, ok := p.TXT.DeviceType.Get(); ok {
		filters = append(filters, Filter{FilterDeviceType, uint64(v)})
	}
	if p.TXT.CommissioningMode != 0 {
		filters = append(filters, Filter{FilterCommissioningMode, 0})
	}
	subs, err := subtypes(filters)
	if err != nil {
		return Service{}, err
	}
	return Service{
		Instance: inst,
		Type:     CommissionableType,
		Subtypes: subs,
		Port:     p.Port,
		TXT:      p.TXT.Strings(),
		Rename: func() string {
			n, err := NewCommissionableInstanceName(rnd)
			if err != nil {
				return inst
			}
			return n
		},
	}, nil
}

// OperationalService builds the _matter._tcp service of one fabric with its
// _I subtype, and _IC while IC=1 (spec 4.3.2.5). Its name is not renamed on conflict.
func OperationalService(compressedFabricID, nodeID uint64, port uint16, txt CommonTXT) Service {
	sub, _ := Subtype(Filter{FilterCompressedFabricID, compressedFabricID})
	subs := []string{sub}
	if txt.IncompleteCommissioning.Or(false) {
		subs = append(subs, "_IC") // spec 4.3.2.5
	}
	return Service{
		Instance: OperationalInstanceName(compressedFabricID, nodeID),
		Type:     OperationalType,
		Subtypes: subs,
		Port:     port,
		TXT:      txt.Strings(),
	}
}

func subtypes(fs []Filter) ([]string, error) {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		s, err := Subtype(f)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}
