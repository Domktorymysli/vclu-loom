package onboarding

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/Domktorymysli/vclu-loom/tlv"
)

// QRPrefix starts every QR code string (spec 5.1.3.1).
const QRPrefix = "MT:"

// Field widths of the Packed Binary Data Structure (spec Table 59).
const (
	versionBits       = 3
	vendorIDBits      = 16
	productIDBits     = 16
	flowBits          = 2
	capabilitiesBits  = 8
	discriminatorBits = 12
	passcodeBits      = 27
	paddingBits       = 4

	packedBits  = versionBits + vendorIDBits + productIDBits + flowBits + capabilitiesBits + discriminatorBits + passcodeBits + paddingBits
	packedBytes = packedBits / 8

	// MaxQRCodeLength is the limit for one product's QR code string (spec 5.1.3.2, Payload Limits).
	MaxQRCodeLength = 255
)

// QRCode returns the "MT:" string after ValidateQRCode(Produce).
func (p *Payload) QRCode() (string, error) {
	c, err := p.qrContent(true)
	if err != nil {
		return "", err
	}
	return QRPrefix + c, nil
}

// QRCodeUnchecked encodes without checking values, only that they fit their fields.
// Like connectedhomeip with SetAllowInvalidPayload, a short discriminator and missing capabilities encode as 0.
func (p *Payload) QRCodeUnchecked() (string, error) {
	c, err := p.qrContent(false)
	if err != nil {
		return "", err
	}
	return QRPrefix + c, nil
}

// ConcatQRCode joins validated payloads into one QR code with the '*' delimiter (spec 5.1.6).
func ConcatQRCode(ps ...Payload) (string, error) {
	if len(ps) == 0 {
		return "", fmt.Errorf("%w: no payloads", ErrInvalid)
	}
	parts := make([]string, len(ps))
	for i := range ps {
		c, err := ps[i].qrContent(true)
		if err != nil {
			return "", fmt.Errorf("payload %d: %w", i, err)
		}
		parts[i] = c
	}
	return QRPrefix + strings.Join(parts, "*"), nil
}

func (p *Payload) qrContent(check bool) (string, error) {
	if check {
		if err := p.ValidateQRCode(Produce); err != nil {
			return "", err
		}
	}
	if p.Version >= 1<<versionBits || p.Flow >= 1<<flowBits || p.Passcode >= 1<<passcodeBits ||
		(!p.Discriminator.Short && p.Discriminator.Value >= 1<<discriminatorBits) {
		return "", fmt.Errorf("%w: a value does not fit its field", ErrInvalid)
	}
	tlvData, err := p.encodeElements()
	if err != nil {
		return "", err
	}
	w := bitWriter{buf: make([]byte, packedBytes, packedBytes+len(tlvData))}
	w.put(uint64(p.Version), versionBits)
	w.put(uint64(p.VendorID), vendorIDBits)
	w.put(uint64(p.ProductID), productIDBits)
	w.put(uint64(p.Flow), flowBits)
	if p.HasCapabilities {
		w.put(uint64(p.Capabilities), capabilitiesBits)
	} else {
		w.put(0, capabilitiesBits)
	}
	if p.Discriminator.Short {
		w.put(0, discriminatorBits)
	} else {
		w.put(uint64(p.Discriminator.Value), discriminatorBits)
	}
	w.put(uint64(p.Passcode), passcodeBits)
	c := EncodeBase38(append(w.buf, tlvData...))
	if check && len(QRPrefix)+len(c) > MaxQRCodeLength {
		return "", fmt.Errorf("%w: QR code of %d characters, limit %d", ErrLength, len(QRPrefix)+len(c), MaxQRCodeLength)
	}
	return c, nil
}

// encodeElements writes the anonymous structure of spec 5.1.5: manufacturer
// elements, then Matter-common ones, each by tag, as connectedhomeip orders them.
func (p *Payload) encodeElements() ([]byte, error) {
	if len(p.Elements) == 0 {
		return nil, nil
	}
	for _, e := range p.Elements {
		if _, err := elementTag(e); err != nil {
			return nil, err
		}
	}
	els := slices.Clone(p.Elements)
	slices.SortStableFunc(els, func(a, b tlv.Value) int {
		return cmp.Compare(a.Tag.Number^0x80, b.Tag.Number^0x80)
	})
	b, err := tlv.Encode([]tlv.Value{{Kind: tlv.KindStruct, Children: els}})
	if err != nil {
		return nil, fmt.Errorf("%w: TLV data: %w", ErrInvalid, err)
	}
	return b, nil
}

// ParseQRCode decodes a QR code string, which may hold several payloads
// separated by '*' (spec 5.1.6). Values are not validated.
func ParseQRCode(s string) ([]Payload, error) {
	content, ok := strings.CutPrefix(s, QRPrefix)
	if !ok {
		return nil, fmt.Errorf("%w: no %q prefix", ErrSyntax, QRPrefix)
	}
	if content == "" {
		return nil, fmt.Errorf("%w: empty QR code", ErrLength)
	}
	var out []Payload
	for chunk := range strings.SplitSeq(content, "*") {
		p, err := parseQRContent(chunk)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// parseQRContent decodes the Base-38 content of one payload.
func parseQRContent(c string) (Payload, error) {
	b, err := DecodeBase38(c)
	if err != nil {
		return Payload{}, err
	}
	if len(b) < packedBytes {
		return Payload{}, fmt.Errorf("%w: %d bytes, need %d", ErrLength, len(b), packedBytes)
	}
	r := bitReader{buf: b}
	p := Payload{HasCapabilities: true}
	p.Version = uint8(r.get(versionBits))
	p.VendorID = uint16(r.get(vendorIDBits))
	p.ProductID = uint16(r.get(productIDBits))
	p.Flow = Flow(r.get(flowBits))
	p.Capabilities = Capabilities(r.get(capabilitiesBits))
	p.Discriminator = LongDiscriminator(uint16(r.get(discriminatorBits)))
	p.Passcode = uint32(r.get(passcodeBits))
	if r.get(paddingBits) != 0 {
		return Payload{}, fmt.Errorf("%w: padding bits are not 0", ErrInvalid)
	}
	if rest := b[packedBytes:]; len(rest) > 0 {
		if p.Elements, err = decodeElements(rest); err != nil {
			return Payload{}, err
		}
	}
	return p, nil
}

// decodeElements reads the anonymous top-level structure (spec 5.1.5) and nothing after it.
func decodeElements(b []byte) ([]tlv.Value, error) {
	vals, err := tlv.Decode(b)
	if err != nil {
		return nil, fmt.Errorf("%w: TLV data: %w", ErrInvalid, err)
	}
	if len(vals) != 1 || vals[0].Kind != tlv.KindStruct || vals[0].Tag != tlv.Anonymous() {
		return nil, fmt.Errorf("%w: TLV data is not one anonymous structure", ErrInvalid)
	}
	for _, e := range vals[0].Children {
		if _, err := elementTag(e); err != nil {
			return nil, err
		}
	}
	return vals[0].Children, nil
}

// ExtractQRCode returns the content after "MT:" of the first '%'-delimited
// segment that starts with it, or "" (connectedhomeip QRCodeSetupPayloadParser::ExtractPayload).
func ExtractQRCode(s string) string {
	for seg := range strings.SplitSeq(s, "%") {
		if c, ok := strings.CutPrefix(seg, QRPrefix); ok && c != "" {
			return c
		}
	}
	return ""
}

// bitWriter packs values least significant bit first (spec 5.1.3.1, Table 58).
type bitWriter struct {
	buf []byte
	n   int
}

func (w *bitWriter) put(v uint64, bits int) {
	for i := range bits {
		if v>>i&1 == 1 {
			w.buf[w.n/8] |= 1 << (w.n % 8)
		}
		w.n++
	}
}

type bitReader struct {
	buf []byte
	n   int
}

func (r *bitReader) get(bits int) uint64 {
	var v uint64
	for i := range bits {
		if r.buf[r.n/8]>>(r.n%8)&1 == 1 {
			v |= 1 << i
		}
		r.n++
	}
	return v
}
