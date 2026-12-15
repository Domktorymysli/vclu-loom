package mdns

// Ports of connectedhomeip src/lib/dnssd/tests/TestServiceNaming.cpp and TestTxtFields.cpp
// at commit 3e201930b3019c69194a6cc46f3505584dffdde0 (vendored in
// third_party/connectedhomeip/dnssd-tests). Each test names its line.

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/dm"
)

// TestServiceNaming.cpp:34 TestMakeInstanceName
func TestCHIPMakeInstanceName(t *testing.T) {
	if got := OperationalInstanceName(0x1234, 0x5678); got != "0000000000001234-0000000000005678" {
		t.Error(got)
	}
	if got := OperationalInstanceName(0x1122334455667788, 0x123456789abcdef); got != "1122334455667788-0123456789ABCDEF" {
		t.Error(got)
	}
}

// TestServiceNaming.cpp:56 TestExtractIdFromInstanceName
func TestCHIPExtractIdFromInstanceName(t *testing.T) {
	ok := []struct {
		s    string
		f, n uint64
	}{
		{"ABCDEF1234567890-1234567890ABCDEF", 0xABCDEF1234567890, 0x1234567890ABCDEF},
		{"1122334455667788-AABBCCDDEEFF1122.some.suffix.here", 0x1122334455667788, 0xaabbccddeeff1122},
	}
	for _, c := range ok {
		f, n, err := ParseOperationalInstanceName(c.s)
		if err != nil || f != c.f || n != c.n {
			t.Errorf("%s: %x %x %v", c.s, f, n, err)
		}
	}
	for _, s := range []string{
		"1x22334455667788-AABBCCDDEEDD1122",
		"1122334455667788x2233445566778899",
		"1122334455667788x2233445566778899.12-33.4455",
		"1122334455667788x2233445566778899.4455",
		"-1234567890ABCDEF",
		"1234567890ABCDEF-",
		"112233445566778-8AABBCCDDEEFF1122",
		"1122334455667788A-ABBCCDDEEFF1122",
		"11223344556677-AABBCCDDEEFF1122",
		"112233445566778899-AABBCCDDEEFF1122",
		"1122334455667788-AABBCCDDEEFF11",
		"1122334455667788-AABBCCDDEEFF112233",
	} {
		if _, _, err := ParseOperationalInstanceName(s); err == nil {
			t.Errorf("%s accepted", s)
		}
	}
}

// TestServiceNaming.cpp:98 TestMakeServiceNameSubtype, :360 TestUnknownFilterTypeIsRejected
func TestCHIPMakeServiceSubtype(t *testing.T) {
	cases := []struct {
		f    Filter
		want string // "" with bad set means an error
		bad  bool
	}{
		{Filter{FilterLongDiscriminator, 3}, "_L3", false},
		{Filter{FilterLongDiscriminator, 1<<12 - 1}, "_L4095", false},
		{Filter{FilterLongDiscriminator, 1 << 12}, "", true},
		{Filter{FilterShortDiscriminator, 3}, "_S3", false},
		{Filter{FilterShortDiscriminator, 1<<4 - 1}, "_S15", false},
		{Filter{FilterShortDiscriminator, 1 << 4}, "", true},
		{Filter{FilterVendorID, 3}, "_V3", false},
		{Filter{FilterVendorID, 0xFFFF}, "_V65535", false},
		{Filter{FilterVendorID, 1 << 16}, "", true},
		{Filter{FilterDeviceType, 3}, "_T3", false},
		{Filter{FilterCommissioningMode, 0}, "_CM", false},
		{Filter{FilterCompressedFabricID, 0xABCD12341111BBBB}, "_IABCD12341111BBBB", false},
		{Filter{FilterNone, 0}, "", false},
		{Filter{FilterInstanceName, 0}, "", true},
		{Filter{FilterType(0xFF), 0}, "", true},
	}
	for _, c := range cases {
		got, err := Subtype(c.f)
		if (err != nil) != c.bad || got != c.want {
			t.Errorf("%+v: %q %v", c.f, got, err)
		}
	}
}

// TestServiceNaming.cpp:173 TestMakeServiceTypeName, :287 RejectsInstanceName, :295 SubtypeCapacity
func TestCHIPMakeServiceTypeName(t *testing.T) {
	cases := []struct {
		f    Filter
		d    DiscoveryType
		want string // CHIP's form, without protocol and domain; "" for an error
	}{
		{Filter{FilterLongDiscriminator, 3}, Commissionable, "_L3._sub._matterc"},
		{Filter{FilterLongDiscriminator, 1<<12 - 1}, Commissionable, "_L4095._sub._matterc"},
		{Filter{FilterLongDiscriminator, 1 << 12}, Commissionable, ""},
		{Filter{FilterShortDiscriminator, 3}, Commissionable, "_S3._sub._matterc"},
		{Filter{FilterShortDiscriminator, 1<<4 - 1}, Commissionable, "_S15._sub._matterc"},
		{Filter{FilterShortDiscriminator, 1 << 4}, Commissionable, ""},
		{Filter{FilterVendorID, 3}, Commissionable, "_V3._sub._matterc"},
		{Filter{FilterVendorID, 1<<16 - 1}, Commissionable, "_V65535._sub._matterc"},
		{Filter{FilterVendorID, 1 << 16}, Commissionable, ""},
		{Filter{FilterDeviceType, 3}, Commissionable, "_T3._sub._matterc"},
		{Filter{FilterCommissioningMode, 0}, Commissionable, "_CM._sub._matterc"},
		{Filter{FilterCompressedFabricID, 0x1234ABCD0000AAAA}, Operational, "_I1234ABCD0000AAAA._sub._matter"},
		{Filter{FilterNone, 0}, Commissionable, "_matterc"},
		{Filter{FilterNone, 0}, Commissioner, "_matterd"},
		{Filter{FilterInstanceName, 0}, Operational, ""},
		{Filter{FilterType(0xFF), 0}, Commissionable, ""},
	}
	for _, c := range cases {
		n, err := ServiceName(c.f, c.d)
		if c.want == "" {
			if err == nil {
				t.Errorf("%+v accepted: %v", c.f, n)
			}
			continue
		}
		// CHIP's string is our name minus the protocol label and the domain.
		if err != nil || len(n) < 3 || n[:len(n)-2].String() != c.want || !n[len(n)-1:].Equal(Local) {
			t.Errorf("%+v: %v %v, want %s", c.f, n, err, c.want)
		}
	}
}

// TestServiceNaming.cpp:260 TestIsValidCommissionInstanceName
func TestCHIPIsValidCommissionInstanceName(t *testing.T) {
	if !ValidCommissionableInstanceName("A") || !ValidCommissionableInstanceName(strings.Repeat("A", 16)) ||
		ValidCommissionableInstanceName("") || ValidCommissionableInstanceName(strings.Repeat("A", 17)) {
		t.Error("instance name length rule")
	}
}

// TestServiceNaming.cpp:272 TestMakeHostNameEmptyInput
func TestCHIPMakeHostName(t *testing.T) {
	if _, err := HostName(nil); err == nil {
		t.Error("empty MAC accepted")
	}
	if got, err := HostName([]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}); err != nil || got != "001122334455" {
		t.Error(got, err)
	}
}

// TestServiceNaming.cpp:331 TestSkipServiceSubtypeLabels
func TestCHIPSkipServiceSubtypeLabels(t *testing.T) {
	cases := map[string]string{
		"_matterc._udp.default.service.arpa.":                        "_matterc._udp.default.service.arpa.",
		"_matter._tcp.default.service.arpa.":                         "_matter._tcp.default.service.arpa.",
		"_S15._sub._matterc._udp.default.service.arpa.":              "_matterc._udp.default.service.arpa.",
		"_L3840._sub._matterc._udp.default.service.arpa.":            "_matterc._udp.default.service.arpa.",
		"_I0123456789ABCDEF._sub._matter._tcp.default.service.arpa.": "_matter._tcp.default.service.arpa.",
		"_S15._subtype._matterc._udp.":                               "_S15._subtype._matterc._udp.",
		"_S15._su._matterc._udp.":                                    "_S15._su._matterc._udp.",
		"_matterc._udp._sub.default.service.arpa.":                   "_matterc._udp._sub.default.service.arpa.",
		"_S15._sub":            "_S15._sub",
		"_matterc":             "_matterc",
		"":                     "",
		"._sub._matterc._udp.": "._sub._matterc._udp.",
	}
	for in, want := range cases {
		if got := SkipSubtypeLabels(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// TestTxtFields.cpp:44 TestGetTxtFieldKey, :98 TestGetTxtFieldKeyCaseInsensitive
func TestCHIPTxtFieldKey(t *testing.T) {
	keys := map[string]TXTKey{
		"D": KeyLongDiscriminator, "VP": KeyVendorProduct, "CM": KeyCommissioningMode, "DT": KeyDeviceType,
		"DN": KeyDeviceName, "RI": KeyRotatingID, "PI": KeyPairingInstruction, "PH": KeyPairingHint,
		"SII": KeySessionIdleInterval, "SAI": KeySessionActiveInterval, "SAT": KeySessionActiveThreshold,
		"T": KeyTCP, "ICD": KeyICD, "XX": KeyUnknown, "CP": KeyCommissionerPasscode,
		"d": KeyLongDiscriminator, "vp": KeyVendorProduct, "Vp": KeyVendorProduct, "vP": KeyVendorProduct, "Xx": KeyUnknown,
	}
	for k, want := range keys {
		if got := ParseTXTKey(k); got != want {
			t.Errorf("%s: %v", k, got)
		}
	}
}

// TestTxtFields.cpp:124 TestGetProduct, :148 TestGetVendor
func TestCHIPTxtVendorProduct(t *testing.T) {
	product := map[string]uint16{"123+456": 456, "123+": 0, "+456": 456, "123": 0, "123+65536": 0, "": 0}
	for vp, want := range product {
		if got := productOf(vp).Or(0); got != want {
			t.Errorf("product %q: %d", vp, got)
		}
	}
	vendor := map[string]uint16{"123+456": 123, "123+": 123, "+456": 0, "123": 123, "65536+456": 0}
	for vp, want := range vendor {
		if got := vendorOf(vp).Or(0); got != want {
			t.Errorf("vendor %q: %d", vp, got)
		}
	}
}

func commissionable(kv ...string) CommissionableTXT { return ParseCommissionableTXT(kv) }

// TestTxtFields.cpp:169, :181, :221, :235, :318, :358: numeric keys and their overflow
func TestCHIPTxtNumbers(t *testing.T) {
	check := func(line int, got, want uint64) {
		t.Helper()
		if got != want {
			t.Errorf("TestTxtFields.cpp:%d: got %d want %d", line, got, want)
		}
	}
	check(169, uint64(commissionable("D=1234").LongDiscriminator), 1234)
	check(169, uint64(commissionable("D=65536").LongDiscriminator), 0)
	for v, want := range map[string]uint64{"0": 0, "1": 1, "2": 2, "256": 0} {
		check(181, uint64(commissionable("CM="+v).CommissioningMode), want)
	}
	check(221, uint64(commissionable("DT=1234").DeviceType.Or(0)), 1234)
	check(221, uint64(commissionable("DT=4294967296").DeviceType.Or(0)), 0)
	for _, v := range []string{"+5", " 5", "-5"} {
		check(235, uint64(commissionable("D="+v).LongDiscriminator), 0)
	}
	check(235, uint64(commissionable("DT=+5").DeviceType.Or(0)), 0)
	check(235, uint64(commissionable("DT= 5").DeviceType.Or(0)), 0)
	check(235, uint64(commissionable("CM=+1").CommissioningMode), 0)
	check(235, uint64(commissionable("D=5").LongDiscriminator), 5)
	for v, want := range map[string]uint64{"0": 0, "9": 9, "65536": 0} {
		check(318, uint64(commissionable("PH="+v).PairingHint.Or(0)), want)
	}
	for v, want := range map[string]bool{"0": false, "1": true, "256": false} {
		if commissionable("CP="+v).CommissionerPasscode != want {
			t.Errorf("TestTxtFields.cpp:358 CP=%s", v)
		}
	}
}

// TestTxtFields.cpp:259 TestGetDeviceName, :332 TestGetPairingInstruction
func TestCHIPTxtStrings(t *testing.T) {
	if got := commissionable("DN=testname").DeviceName; got != "testname" {
		t.Error(got)
	}
	long := strings.Repeat("a", MaxDeviceNameLen)
	if got := commissionable("DN=" + long + "b").DeviceName; got != long {
		t.Error("device name not truncated:", got)
	}
	if got := commissionable("PI=something").PairingInstruction; got != "something" {
		t.Error(got)
	}
	long = strings.Repeat("a", MaxPairingInstructionLen)
	if got := commissionable("PI=" + long).PairingInstruction; got != long {
		t.Error("exact max")
	}
	if got := commissionable("PI=" + long + "b").PairingInstruction; got != long {
		t.Error("pairing instruction not truncated")
	}
}

// TestTxtFields.cpp:278 TestGetRotatingDeviceId
func TestCHIPTxtRotatingID(t *testing.T) {
	if got := commissionable("RI=0A1B").RotatingID; !bytes.Equal(got, []byte{0x0A, 0x1B}) {
		t.Error(got)
	}
	for _, v := range []string{"0A1BC", "0ATT"} {
		if got := commissionable("RI=" + v).RotatingID; len(got) != 0 {
			t.Errorf("%s: %x", v, got)
		}
	}
	if got := commissionable("RI=0a1b").RotatingID; !bytes.Equal(got, []byte{0x0A, 0x1B}) {
		t.Error("lower case", got)
	}
	var full strings.Builder
	for i := range MaxRotatingIDLen {
		fmt.Fprintf(&full, "%02X", i)
	}
	got := commissionable("RI=" + full.String()).RotatingID
	if len(got) != MaxRotatingIDLen || got[49] != 49 {
		t.Errorf("50 bytes: %x", got)
	}
}

// TestTxtFields.cpp:398 TestFillDiscoveredNodeDataFromTxt: each key fills its field only.
func TestCHIPTxtFill(t *testing.T) {
	cases := []struct {
		kv   string
		want CommissionableTXT
	}{
		{"D=840", CommissionableTXT{LongDiscriminator: 840}},
		{"VP=123+456", CommissionableTXT{VendorID: dm.Some[uint16](123), ProductID: dm.Some[uint16](456)}},
		{"CM=1", CommissionableTXT{CommissioningMode: 1}},
		{"CP=1", CommissionableTXT{CommissionerPasscode: true}},
		{"DT=1", CommissionableTXT{DeviceType: dm.Some[uint32](1)}},
		{"DN=abc", CommissionableTXT{DeviceName: "abc"}},
		{"RI=1A2B", CommissionableTXT{RotatingID: []byte{0x1A, 0x2B}}},
		{"PI=hint", CommissionableTXT{PairingInstruction: "hint"}},
		{"PH=1", CommissionableTXT{PairingHint: dm.Some[uint16](1)}},
	}
	for _, c := range cases {
		if got := commissionable(c.kv); fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%s: %+v", c.kv, got)
		}
	}
}

func ms32(n int) dm.Optional[time.Duration] { return dm.Some(time.Duration(n) * time.Millisecond) }

// TestTxtFields.cpp SII (530, 907), SAI (593, 978), SAT (656, 1049): the discovered
// and resolved variants are one parser here, run for both record kinds.
func TestCHIPTxtSessionParameters(t *testing.T) {
	both := func(kv string) []CommonTXT {
		return []CommonTXT{ParseOperationalTXT([]string{kv}), commissionable(kv).CommonTXT}
	}
	invalid := []string{"-1", "1095216660481", "0x20", "0700", "123abc"}
	for _, key := range []string{"SII", "SAI"} {
		get := func(c CommonTXT) dm.Optional[time.Duration] {
			if key == "SII" {
				return c.SessionIdleInterval
			}
			return c.SessionActiveInterval
		}
		for _, c := range both(key + "=1") {
			if get(c) != ms32(1) || c.SessionActiveThreshold.Present() || c.ICDLongIdle.Present() || c.TCPClient || c.TCPServer {
				t.Errorf("%s=1: %+v", key, c)
			}
		}
		for _, c := range both(key + "=3600000") {
			if get(c) != ms32(3600000) {
				t.Errorf("%s max", key)
			}
		}
		for _, v := range append(invalid, "3600001") {
			for _, c := range both(key + "=" + v) {
				if get(c).Present() {
					t.Errorf("%s=%s accepted", key, v)
				}
			}
		}
	}
	for _, c := range both("SAT=1") {
		if c.SessionActiveThreshold != ms32(1) {
			t.Error("SAT=1")
		}
	}
	for _, c := range both("SAT=65535") {
		if c.SessionActiveThreshold != ms32(65535) {
			t.Error("SAT max")
		}
	}
	for _, v := range append(invalid, "65536") {
		for _, c := range both("SAT=" + v) {
			if c.SessionActiveThreshold.Present() {
				t.Errorf("SAT=%s accepted", v)
			}
		}
	}
}

// TestTxtFields.cpp:719, :1120 TCP support (T)
func TestCHIPTxtTCP(t *testing.T) {
	cases := map[string][2]bool{ // client, server
		"0": {false, false}, "1": {false, false}, "2": {true, false}, "3": {true, false},
		"4": {false, true}, "5": {false, true}, "6": {true, true}, "7": {true, true},
		"8": {false, false}, "asdf": {false, false},
	}
	for v, want := range cases {
		c := ParseOperationalTXT([]string{"T=" + v})
		if c.TCPClient != want[0] || c.TCPServer != want[1] {
			t.Errorf("T=%s: %+v", v, c)
		}
	}
}

// TestTxtFields.cpp:805, :1214 ICD
func TestCHIPTxtICD(t *testing.T) {
	if c := ParseOperationalTXT([]string{"ICD=1"}); c.ICDLongIdle != dm.Some(true) {
		t.Error("ICD=1")
	}
	if c := ParseOperationalTXT([]string{"ICD=0"}); c.ICDLongIdle != dm.Some(false) {
		t.Error("ICD=0")
	}
	for _, kv := range []string{"ICD=asdf", "ICD=", "ICD"} {
		if c := ParseOperationalTXT([]string{kv}); c.ICDLongIdle.Present() {
			t.Errorf("%s accepted", kv)
		}
	}
}
