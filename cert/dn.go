package cert

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
)

// AttrTag is the TLV tag of a DN attribute (spec 6.5.6.1). Tags 1-15 are standard
// attributes encoded as UTF8String; the same tag | 0x80 marks a PrintableString.
type AttrTag uint8

const (
	AttrCommonName AttrTag = 1 + iota
	AttrSurname
	AttrSerialNumber
	AttrCountryName
	AttrLocalityName
	AttrStateOrProvinceName
	AttrOrgName
	AttrOrgUnitName
	AttrTitle
	AttrName
	AttrGivenName
	AttrInitials
	AttrGenQualifier
	AttrDNQualifier
	AttrPseudonym
	AttrDomainComponent // IA5String in X.509
	AttrMatterNodeID
	AttrMatterFirmwareSigningID
	AttrMatterICACID
	AttrMatterRCACID
	AttrMatterFabricID
	AttrMatterNOCCAT
	AttrMatterVVSID

	// AttrPrintable is ORed into a standard attribute tag for PrintableString (spec Table 87).
	AttrPrintable AttrTag = 0x80
)

// standardAttrOIDs holds the last arc of 2.5.4.x for tags 1-15 (Table 87).
var standardAttrOIDs = [...]byte{0, 3, 4, 5, 6, 7, 8, 10, 11, 12, 41, 42, 43, 44, 46, 65}

// Attr is one RDN of a Matter DN; Value is set for Matter attributes, String for the others.
type Attr struct {
	Tag    AttrTag
	Value  uint64
	String string
}

func (a Attr) base() AttrTag { return a.Tag &^ AttrPrintable }

// IsMatter reports whether the attribute is a Matter-specific integer (spec 6.1.1).
func (a Attr) IsMatter() bool { return a.Tag >= AttrMatterNodeID && a.Tag <= AttrMatterVVSID }

// DN is a distinguished name: one attribute per RDN, in certificate order.
type DN []Attr

// Equal compares two DNs attribute by attribute (spec 6.5.6.1).
func (d DN) Equal(o DN) bool { return slices.Equal(d, o) }

func (d DN) String() string {
	var b bytes.Buffer
	for i, a := range d {
		if i > 0 {
			b.WriteString(", ")
		}
		if a.IsMatter() {
			fmt.Fprintf(&b, "%d=%X", a.Tag, a.Value)
		} else {
			fmt.Fprintf(&b, "%d=%q", a.Tag, a.String)
		}
	}
	return b.String()
}

// validAttr checks one attribute's tag and value, for both encodings (spec 6.5.6.1, 6.5.6.3).
func validAttr(a Attr) bool {
	if strings.HasSuffix(a.String, "\x00") || len(a.String) > MaxTLVSize {
		return false // no terminator (spec A.11.2); longer never fits a certificate
	}
	switch {
	case a.Tag >= AttrCommonName && a.Tag <= AttrPseudonym:
		return true
	case a.Tag == AttrDomainComponent:
		return isIA5(a.String)
	case a.Tag > AttrPrintable && a.Tag <= AttrPrintable|AttrPseudonym:
		return isPrintable(a.String)
	case a.Tag == AttrMatterNodeID:
		return isOperationalNodeID(a.Value)
	case a.Tag == AttrMatterFabricID:
		return a.Value != 0
	case a.Tag == AttrMatterNOCCAT:
		return a.Value <= 0xffffffff && a.Value&0xffff != 0
	case a.IsMatter():
		return true
	}
	return false
}

// isOperationalNodeID is the operational range of spec Table 4.
func isOperationalNodeID(v uint64) bool { return v >= 1 && v <= 0xFFFFFFEFFFFFFFFF }

func isIA5(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// isPrintable is the PrintableString alphabet (X.680 41.4).
func isPrintable(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case bytes.IndexByte([]byte(" '()+,-./:=?"), c) >= 0:
		default:
			return false
		}
	}
	return true
}

// Type returns the certificate type the DN describes and applies the rules of spec 6.5.6.3.
func (d DN) Type() (Type, error) {
	t := TypeNotSpecified
	fabrics, cats := 0, 0
	var catIDs [MaxCATs]uint16
	for _, a := range d {
		var at Type
		switch a.Tag {
		case AttrMatterRCACID:
			at = TypeRoot
		case AttrMatterICACID:
			at = TypeICA
		case AttrMatterNodeID:
			at = TypeNode
		case AttrMatterFirmwareSigningID:
			at = TypeFirmwareSigning
		case AttrMatterVVSID:
			at = TypeVIDVerificationSigner
		case AttrMatterFabricID:
			fabrics++
			continue
		case AttrMatterNOCCAT:
			if cats == MaxCATs {
				return TypeNotSpecified, fmt.Errorf("%w: more than %d CATs", ErrWrongDN, MaxCATs)
			}
			id := uint16(a.Value >> 16)
			for _, prev := range catIDs[:cats] {
				if prev == id {
					return TypeNotSpecified, fmt.Errorf("%w: CAT identifier %04X twice", ErrWrongDN, id)
				}
			}
			catIDs[cats] = id
			cats++
			continue
		default:
			continue
		}
		if t != TypeNotSpecified {
			return TypeNotSpecified, fmt.Errorf("%w: more than one Matter identifier", ErrWrongDN)
		}
		t = at
	}
	switch {
	case fabrics > 1:
		return TypeNotSpecified, fmt.Errorf("%w: fabric ID twice", ErrWrongDN)
	case t == TypeNode && fabrics == 0:
		return TypeNotSpecified, fmt.Errorf("%w: NOC without fabric ID", ErrWrongDN)
	case cats > 0 && t != TypeNode:
		return TypeNotSpecified, fmt.Errorf("%w: CAT outside a NOC", ErrWrongDN)
	case t == TypeVIDVerificationSigner && fabrics > 0:
		return TypeNotSpecified, fmt.Errorf("%w: VVSC with fabric ID", ErrWrongDN)
	case t == TypeNotSpecified && len(d) == 1 && d[0].Tag == AttrCommonName && d[0].String == "*":
		return TypeNetworkIdentity, nil
	}
	return t, nil
}

// find returns the value of the only attribute with tag; ErrNotFound if absent, ErrWrongDN if repeated.
func (d DN) find(tag AttrTag) (uint64, error) {
	var v uint64
	n := 0
	for _, a := range d {
		if a.Tag == tag {
			v = a.Value
			n++
		}
	}
	switch n {
	case 0:
		return 0, ErrNotFound
	case 1:
		return v, nil
	}
	return 0, ErrWrongDN
}

// ID returns the Matter identifier that gives the certificate its type (node, ICAC, RCAC, ...).
func (d DN) ID() (uint64, error) {
	t, err := d.Type()
	if err != nil {
		return 0, err
	}
	switch t {
	case TypeRoot:
		return d.find(AttrMatterRCACID)
	case TypeICA:
		return d.find(AttrMatterICACID)
	case TypeNode:
		return d.find(AttrMatterNodeID)
	case TypeFirmwareSigning:
		return d.find(AttrMatterFirmwareSigningID)
	case TypeVIDVerificationSigner:
		return d.find(AttrMatterVVSID)
	}
	return 0, ErrWrongDN
}

// FabricID returns the matter-fabric-id attribute.
func (d DN) FabricID() (uint64, error) { return d.find(AttrMatterFabricID) }

// CATs returns the CASE Authenticated Tags in DN order (spec 6.5.6.3); only a NOC has them.
func (d DN) CATs() ([]uint32, error) {
	t, err := d.Type()
	if err != nil {
		return nil, err
	}
	if t != TypeNode {
		return nil, fmt.Errorf("%w: CATs need a NOC", ErrWrongType)
	}
	var cats []uint32
	for _, a := range d {
		if a.Tag == AttrMatterNOCCAT {
			cats = append(cats, uint32(a.Value))
		}
	}
	return cats, nil
}

// derOID returns the attribute type OID and the DER string tag for its value.
func (a Attr) derOID() (oid []byte, strTag byte) {
	switch b := a.base(); {
	case a.IsMatter():
		return matterOID(1, byte(a.Tag-AttrMatterNodeID+1)), tagUTF8String
	case b == AttrDomainComponent:
		return oidDomainComponent, tagIA5String
	default:
		strTag = tagUTF8String
		if a.Tag&AttrPrintable != 0 {
			strTag = tagPrintable
		}
		return []byte{0x55, 0x04, standardAttrOIDs[b]}, strTag
	}
}

// hexDigits returns the length of the hex string for a Matter attribute (spec 6.1.1).
func (a Attr) hexDigits() int {
	if a.Tag == AttrMatterNOCCAT {
		return 8
	}
	return 16
}

func (d DN) encodeDER() []byte {
	var rdns []byte
	for _, a := range d {
		oid, strTag := a.derOID()
		val := []byte(a.String)
		if a.IsMatter() {
			val = fmt.Appendf(nil, "%0*X", a.hexDigits(), a.Value)
		}
		atv := derElem(tagSequence, derElem(tagOID, oid), derElem(strTag, val))
		rdns = append(rdns, derElem(tagSet, atv)...)
	}
	return derElem(tagSequence, rdns)
}

// parseDNDER reads an X.509 Name into a Matter DN.
func parseDNDER(name []byte) (DN, error) {
	r := &derReader{name}
	var d DN
	for !r.empty() {
		set, ok := r.sub(tagSet)
		if !ok {
			return nil, fmt.Errorf("%w: RDN", ErrInvalid)
		}
		atv, ok := set.sub(tagSequence)
		if !ok || !set.empty() {
			return nil, fmt.Errorf("%w: RDN must hold one attribute", ErrInvalid)
		}
		oid, ok := atv.readOID()
		if !ok {
			return nil, fmt.Errorf("%w: attribute type", ErrInvalid)
		}
		strTag, val, _, ok := atv.next()
		if !ok || !atv.empty() {
			return nil, fmt.Errorf("%w: attribute value", ErrInvalid)
		}
		a, err := attrFromDER(oid, strTag, val)
		if err != nil {
			return nil, err
		}
		d = append(d, a)
		if len(d) > MaxRDNs {
			return nil, fmt.Errorf("%w: more than %d RDNs", ErrInvalid, MaxRDNs)
		}
	}
	if len(d) == 0 {
		return nil, fmt.Errorf("%w: empty DN", ErrInvalid)
	}
	return d, nil
}

func attrFromDER(oid []byte, strTag byte, val []byte) (Attr, error) {
	var a Attr
	switch {
	case len(oid) == 3 && oid[0] == 0x55 && oid[1] == 0x04:
		for i := AttrCommonName; i <= AttrPseudonym; i++ {
			if standardAttrOIDs[i] == oid[2] {
				a.Tag = i
			}
		}
		switch strTag {
		case tagUTF8String:
		case tagPrintable:
			a.Tag |= AttrPrintable
		default:
			a.Tag = 0
		}
		a.String = string(val)
	case bytes.Equal(oid, oidDomainComponent) && strTag == tagIA5String:
		a.Tag, a.String = AttrDomainComponent, string(val)
	case len(oid) == len(oidMatterArc)+2 && bytes.HasPrefix(oid, oidMatterArc) && oid[len(oidMatterArc)] == 1 &&
		oid[len(oid)-1] >= 1 && oid[len(oid)-1] <= 7 && strTag == tagUTF8String:
		a.Tag = AttrMatterNodeID + AttrTag(oid[len(oid)-1]-1)
		v, ok := parseUpperHex(val, a.hexDigits())
		if !ok {
			return a, fmt.Errorf("%w: Matter attribute %q", ErrInvalid, val)
		}
		a.Value = v
	}
	if a.Tag == 0 || a.Tag == AttrPrintable || !validAttr(a) || (strTag == tagUTF8String && !validUTF8(val)) {
		return a, fmt.Errorf("%w: unsupported or invalid DN attribute", ErrInvalid)
	}
	return a, nil
}

// parseUpperHex parses exactly n uppercase hex digits (spec 6.1.1).
func parseUpperHex(b []byte, n int) (uint64, bool) {
	if len(b) != n {
		return 0, false
	}
	var v uint64
	for _, c := range b {
		switch {
		case c >= '0' && c <= '9':
			v = v<<4 | uint64(c-'0')
		case c >= 'A' && c <= 'F':
			v = v<<4 | uint64(c-'A'+10)
		default:
			return 0, false
		}
	}
	return v, true
}
