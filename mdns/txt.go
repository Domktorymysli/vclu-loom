package mdns

import (
	"encoding/hex"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Domktorymysli/vclu-loom/dm"
)

// TXT value limits (spec 4.3.1.9, 4.3.1.10, 4.3.1.12, 4.3.4).
const (
	MaxDeviceNameLen         = 32
	MaxRotatingIDLen         = 50
	MaxPairingInstructionLen = 128
	MaxRetryInterval         = time.Hour // SII, SAI
	MaxActiveThreshold       = 65535 * time.Millisecond
)

// TXTKey is a known Matter TXT key.
type TXTKey int

const (
	KeyUnknown TXTKey = iota
	KeyLongDiscriminator
	KeyVendorProduct
	KeyCommissioningMode
	KeyDeviceType
	KeyDeviceName
	KeyRotatingID
	KeyPairingInstruction
	KeyPairingHint
	KeyCommissionerPasscode
	KeySessionIdleInterval
	KeySessionActiveInterval
	KeySessionActiveThreshold
	KeyTCP
	KeyICD
	KeyIncompleteCommissioning
)

var txtKeys = map[string]TXTKey{
	"D": KeyLongDiscriminator, "VP": KeyVendorProduct, "CM": KeyCommissioningMode,
	"DT": KeyDeviceType, "DN": KeyDeviceName, "RI": KeyRotatingID, "PI": KeyPairingInstruction,
	"PH": KeyPairingHint, "CP": KeyCommissionerPasscode, "SII": KeySessionIdleInterval,
	"SAI": KeySessionActiveInterval, "SAT": KeySessionActiveThreshold, "T": KeyTCP, "ICD": KeyICD,
	"IC": KeyIncompleteCommissioning,
}

// ParseTXTKey maps a key, in any case, to a TXTKey.
func ParseTXTKey(k string) TXTKey { return txtKeys[strings.ToUpper(k)] }

// CommonTXT holds the keys shared by all Matter services (spec 4.3.4).
type CommonTXT struct {
	SessionIdleInterval    dm.Optional[time.Duration] // SII
	SessionActiveInterval  dm.Optional[time.Duration] // SAI
	SessionActiveThreshold dm.Optional[time.Duration] // SAT
	TCPClient, TCPServer   bool                       // T bits 1 and 2; operational only
	ICDLongIdle            dm.Optional[bool]          // ICD
	// IncompleteCommissioning is IC (spec 4.3.2.7); operational only.
	IncompleteCommissioning dm.Optional[bool]
}

// CommissionableTXT holds the keys of commissionable node discovery (spec 4.3.1.4-4.3.1.12).
type CommissionableTXT struct {
	CommonTXT
	LongDiscriminator    uint16              // D
	VendorID             dm.Optional[uint16] // VP before '+'
	ProductID            dm.Optional[uint16] // VP after '+'
	CommissioningMode    uint8               // CM
	DeviceType           dm.Optional[uint32] // DT
	DeviceName           string              // DN
	RotatingID           []byte              // RI
	PairingHint          dm.Optional[uint16] // PH
	PairingInstruction   string              // PI
	CommissionerPasscode bool                // CP
}

// parseDecimal accepts plain decimal digits without leading zeros, as CHIP does.
func parseDecimal(s string, bits int) (uint64, bool) {
	if s == "" || len(s) > 10 || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(s, 10, bits)
	if err != nil {
		return 0, false
	}
	return v, true
}

func parseU16(s string) dm.Optional[uint16] {
	if v, ok := parseDecimal(s, 16); ok {
		return dm.Some(uint16(v))
	}
	return dm.Optional[uint16]{}
}

func vendorOf(vp string) dm.Optional[uint16] {
	v, _, _ := strings.Cut(vp, "+")
	return parseU16(v)
}

func productOf(vp string) dm.Optional[uint16] {
	_, p, ok := strings.Cut(vp, "+")
	if !ok {
		return dm.Optional[uint16]{}
	}
	return parseU16(p)
}

func retryInterval(s string) dm.Optional[time.Duration] {
	if v, ok := parseDecimal(s, 32); ok && time.Duration(v)*time.Millisecond <= MaxRetryInterval {
		return dm.Some(time.Duration(v) * time.Millisecond)
	}
	return dm.Optional[time.Duration]{}
}

// activeThreshold treats 0 as absent, as CHIP does.
func activeThreshold(s string) dm.Optional[time.Duration] {
	if v, ok := parseDecimal(s, 16); ok && v != 0 {
		return dm.Some(time.Duration(v) * time.Millisecond)
	}
	return dm.Optional[time.Duration]{}
}

// truncate cuts s to at most n bytes without splitting a UTF-8 sequence.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func rotatingID(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) > MaxRotatingIDLen {
		return nil
	}
	return b
}

// bool01 reads "0" or "1"; anything else is absent.
func bool01(v string) dm.Optional[bool] {
	switch v {
	case "0":
		return dm.Some(false)
	case "1":
		return dm.Some(true)
	}
	return dm.Optional[bool]{}
}

// set applies one common key; invalid values leave the field absent (spec 4.3.4).
func (c *CommonTXT) set(k TXTKey, v string) {
	switch k {
	case KeySessionIdleInterval:
		c.SessionIdleInterval = retryInterval(v)
	case KeySessionActiveInterval:
		c.SessionActiveInterval = retryInterval(v)
	case KeySessionActiveThreshold:
		c.SessionActiveThreshold = activeThreshold(v)
	case KeyTCP:
		n, _ := parseDecimal(v, 8)
		c.TCPClient = n&(1<<1) != 0
		c.TCPServer = n&(1<<2) != 0
	case KeyICD:
		c.ICDLongIdle = bool01(v)
	case KeyIncompleteCommissioning:
		c.IncompleteCommissioning = bool01(v)
	}
}

func (c *CommissionableTXT) set(k TXTKey, v string) {
	switch k {
	case KeyLongDiscriminator:
		// Up to four digits and 12 bits, otherwise ignored (spec 4.3.1.5).
		if d := parseU16(v); len(v) <= 4 && d.Or(4096) < 4096 {
			c.LongDiscriminator = d.Or(0)
		}
	case KeyVendorProduct:
		c.VendorID, c.ProductID = vendorOf(v), productOf(v)
	case KeyCommissioningMode:
		n, _ := parseDecimal(v, 8)
		c.CommissioningMode = uint8(n)
	case KeyDeviceType:
		if n, ok := parseDecimal(v, 32); ok {
			c.DeviceType = dm.Some(uint32(n))
		} else {
			c.DeviceType = dm.Optional[uint32]{}
		}
	case KeyDeviceName:
		c.DeviceName = truncate(v, MaxDeviceNameLen)
	case KeyRotatingID:
		c.RotatingID = rotatingID(v)
	case KeyPairingInstruction:
		c.PairingInstruction = truncate(v, MaxPairingInstructionLen)
	case KeyPairingHint:
		c.PairingHint = parseU16(v)
	case KeyCommissionerPasscode:
		c.CommissionerPasscode = v == "1"
	default:
		c.CommonTXT.set(k, v)
	}
}

// ParseOperationalTXT reads the keys of an operational TXT record; unknown keys are ignored.
func ParseOperationalTXT(strs []string) CommonTXT {
	var c CommonTXT
	for _, kv := range TXTPairs(strs) {
		c.set(ParseTXTKey(kv[0]), kv[1])
	}
	return c
}

// ParseCommissionableTXT reads the keys of a commissionable TXT record; unknown keys are ignored.
func ParseCommissionableTXT(strs []string) CommissionableTXT {
	var c CommissionableTXT
	for _, kv := range TXTPairs(strs) {
		c.set(ParseTXTKey(kv[0]), kv[1])
	}
	return c
}

func ms(d time.Duration) string { return strconv.FormatInt(d.Milliseconds(), 10) }

// strings writes the common keys, clamped to their limits; T only when operational.
// With ICD=1 SII is left out, as CHIP does.
func (c CommonTXT) strings(operational bool) []string {
	var out []string
	lit := c.ICDLongIdle.Or(false)
	if v, ok := c.SessionIdleInterval.Get(); ok && !lit {
		out = append(out, "SII="+ms(min(v, MaxRetryInterval)))
	}
	if v, ok := c.SessionActiveInterval.Get(); ok {
		out = append(out, "SAI="+ms(min(v, MaxRetryInterval)))
	}
	if v, ok := c.SessionActiveThreshold.Get(); ok {
		out = append(out, "SAT="+ms(min(v, MaxActiveThreshold)))
	}
	if t := tcpBits(c); operational && t != 0 {
		out = append(out, "T="+strconv.Itoa(t))
	}
	if v, ok := c.ICDLongIdle.Get(); ok {
		out = append(out, "ICD="+map[bool]string{false: "0", true: "1"}[v])
	}
	if v, ok := c.IncompleteCommissioning.Get(); ok && operational {
		out = append(out, "IC="+map[bool]string{false: "0", true: "1"}[v])
	}
	return out
}

func tcpBits(c CommonTXT) int {
	t := 0
	if c.TCPClient {
		t |= 1 << 1
	}
	if c.TCPServer {
		t |= 1 << 2
	}
	return t
}

// Strings returns the TXT strings of an operational record (spec 4.3.2.6, 4.3.4).
func (c CommonTXT) Strings() []string { return c.strings(true) }

// Strings returns the TXT strings in the order of spec 4.3.1.
func (c CommissionableTXT) Strings() []string {
	out := []string{"D=" + strconv.Itoa(int(c.LongDiscriminator))}
	if v, ok := c.VendorID.Get(); ok {
		vp := strconv.Itoa(int(v))
		if p, ok := c.ProductID.Get(); ok {
			vp += "+" + strconv.Itoa(int(p))
		}
		out = append(out, "VP="+vp)
	}
	out = append(out, "CM="+strconv.Itoa(int(c.CommissioningMode)))
	if v, ok := c.DeviceType.Get(); ok {
		out = append(out, "DT="+strconv.FormatUint(uint64(v), 10))
	}
	if c.DeviceName != "" {
		out = append(out, "DN="+truncate(c.DeviceName, MaxDeviceNameLen))
	}
	if len(c.RotatingID) > 0 && len(c.RotatingID) <= MaxRotatingIDLen {
		out = append(out, "RI="+strings.ToUpper(hex.EncodeToString(c.RotatingID)))
	}
	if v, ok := c.PairingHint.Get(); ok {
		out = append(out, "PH="+strconv.Itoa(int(v)))
	}
	if c.PairingInstruction != "" {
		out = append(out, "PI="+truncate(c.PairingInstruction, MaxPairingInstructionLen))
	}
	if c.CommissionerPasscode {
		out = append(out, "CP=1")
	}
	return append(out, c.strings(false)...)
}
