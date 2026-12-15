package mdns

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Matter service type labels (spec 4.3.1, 4.3.2.3, 4.3.3) and the subtype marker (RFC 6763 7.1).
const (
	commissionableLabel = "_matterc"
	operationalLabel    = "_matter"
	commissionerLabel   = "_matterd"
	subLabel            = "_sub"
)

// Service types and the mDNS domain.
var (
	CommissionableType = Name{commissionableLabel, "_udp"}
	OperationalType    = Name{operationalLabel, "_tcp"}
	CommissionerType   = Name{commissionerLabel, "_udp"}
	Local              = Name{"local"}
	// ServicesName is the DNS-SD service type enumeration name (RFC 6763 9).
	ServicesName = Name{"_services", "_dns-sd", "_udp", "local"}
)

// DiscoveryType selects one of the Matter services.
type DiscoveryType int

const (
	Commissionable DiscoveryType = iota // _matterc._udp, spec 4.3.1
	Operational                         // _matter._tcp, spec 4.3.2
	Commissioner                        // _matterd._udp, spec 4.3.3
)

// FilterType is a subtype kind (spec 4.3.1.3, 4.3.2.3).
type FilterType int

const (
	FilterNone               FilterType = iota
	FilterShortDiscriminator            // _S<dd>, 4 bits
	FilterLongDiscriminator             // _L<dddd>, 12 bits
	FilterVendorID                      // _V<ddddd>
	FilterDeviceType                    // _T<ddd>
	FilterCommissioningMode             // _CM
	FilterCommissioner                  // _D<d>, 0 or 1
	FilterCompressedFabricID            // _I<16 hex>
	FilterInstanceName                  // an instance, not a subtype
)

// Filter is a browse filter: a subtype with its code.
type Filter struct {
	Type FilterType
	Code uint64
}

var (
	errFilter   = errors.New("mdns: invalid filter")
	errInstance = errors.New("mdns: invalid operational instance name")
)

// Subtype returns the subtype label of f, "" for FilterNone.
func Subtype(f Filter) (string, error) {
	switch f.Type {
	case FilterNone:
		return "", nil
	case FilterShortDiscriminator:
		if f.Code >= 1<<4 {
			return "", errFilter
		}
		return "_S" + strconv.FormatUint(f.Code, 10), nil
	case FilterLongDiscriminator:
		if f.Code >= 1<<12 {
			return "", errFilter
		}
		return "_L" + strconv.FormatUint(f.Code, 10), nil
	case FilterVendorID:
		if f.Code >= 1<<16 {
			return "", errFilter
		}
		return "_V" + strconv.FormatUint(f.Code, 10), nil
	case FilterDeviceType:
		if f.Code >= 1<<32 {
			return "", errFilter
		}
		return "_T" + strconv.FormatUint(f.Code, 10), nil
	case FilterCommissioningMode:
		return "_CM", nil
	case FilterCommissioner:
		if f.Code > 1 {
			return "", errFilter
		}
		return "_D" + strconv.FormatUint(f.Code, 10), nil
	case FilterCompressedFabricID:
		return fmt.Sprintf("_I%016X", f.Code), nil
	}
	return "", errFilter
}

func typeName(d DiscoveryType) (Name, error) {
	switch d {
	case Commissionable:
		return CommissionableType, nil
	case Operational:
		return OperationalType, nil
	case Commissioner:
		return CommissionerType, nil
	}
	return nil, errFilter
}

// ServiceName is the name to browse for f in d, e.g. _L840._sub._matterc._udp.local.
func ServiceName(f Filter, d DiscoveryType) (Name, error) {
	t, err := typeName(d)
	if err != nil {
		return nil, err
	}
	sub, err := Subtype(f)
	if err != nil {
		return nil, err
	}
	n := Name{}
	if sub != "" {
		n = Name{sub, subLabel}
	}
	return n.Append(t...).Append(Local...), nil
}

// OperationalInstanceName is <compressed fabric id>-<node id>, 16 upper hex digits each (spec 4.3.2.1).
func OperationalInstanceName(compressedFabricID, nodeID uint64) string {
	return fmt.Sprintf("%016X-%016X", compressedFabricID, nodeID)
}

// ParseOperationalInstanceName reverses OperationalInstanceName; anything after
// the 33 characters must start with a dot.
func ParseOperationalInstanceName(s string) (compressedFabricID, nodeID uint64, err error) {
	if len(s) < 33 || (len(s) > 33 && s[33] != '.') || s[16] != '-' {
		return 0, 0, errInstance
	}
	f, err1 := parseHex64(s[:16])
	n, err2 := parseHex64(s[17:33])
	if err1 != nil || err2 != nil {
		return 0, 0, errInstance
	}
	return f, n, nil
}

func parseHex64(s string) (uint64, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 8 {
		return 0, errInstance
	}
	var v uint64
	for _, x := range b {
		v = v<<8 | uint64(x)
	}
	return v, nil
}

// HostName is the link-layer address in upper hex (spec 4.3.1.1).
func HostName(mac []byte) (string, error) {
	if len(mac) == 0 {
		return "", errors.New("mdns: empty link-layer address")
	}
	return strings.ToUpper(hex.EncodeToString(mac)), nil
}

// randomHex returns n random bytes in upper hex.
func randomHex(r io.Reader, n int) (string, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return strings.ToUpper(hex.EncodeToString(b)), nil
}

// NewHostName returns a host name built from a random 48-bit MAC-like value (spec 4.3.1.1).
func NewHostName(r io.Reader) (string, error) { return randomHex(r, 6) }

// NewCommissionableInstanceName returns a random 64-bit instance name (spec 4.3.1).
func NewCommissionableInstanceName(r io.Reader) (string, error) { return randomHex(r, 8) }

// ValidCommissionableInstanceName reports whether s has 1 to 16 characters.
func ValidCommissionableInstanceName(s string) bool { return s != "" && len(s) <= 16 }

// SkipSubtypeLabels drops a leading "<subtype>._sub." from a dotted name.
func SkipSubtypeLabels(s string) string {
	first, rest, ok := strings.Cut(s, ".")
	if !ok || first == "" {
		return s
	}
	if after, ok := strings.CutPrefix(rest, subLabel+"."); ok && after != "" {
		return after
	}
	return s
}
