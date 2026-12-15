package mdns

// Matter Core Specification 1.6.1, 4.3: names, subtypes and TXT keys, with the
// section's examples as vectors.

import (
	"bytes"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Domktorymysli/vclu-loom/dm"
)

// 4.3.2.1 example instance name; 4.3.2.3 example _I subtype (fabric of 4.3.2.2).
func TestSpecOperationalNames(t *testing.T) {
	if got := OperationalInstanceName(0x2906C908D115D362, 0x8FC7772401CD0696); got != "2906C908D115D362-8FC7772401CD0696" {
		t.Error(got)
	}
	n, err := ServiceName(Filter{FilterCompressedFabricID, 0x87E1B004E235A130}, Operational)
	if err != nil || n.String() != "_I87E1B004E235A130._sub._matter._tcp.local" {
		t.Error(n, err)
	}
	f, node, err := ParseOperationalInstanceName("87E1B004E235A130-8FC7772401CD0696")
	if err != nil || f != 0x87E1B004E235A130 || node != 0x8FC7772401CD0696 {
		t.Error(f, node, err)
	}
}

// 4.3.1.1: host name from a 48-bit or 64-bit MAC, upper hex; random names are well formed.
func TestSpecHostAndInstanceNames(t *testing.T) {
	if got, _ := HostName([]byte{0xB7, 0x5A, 0xFB, 0x45, 0x8E, 0xCD}); got != "B75AFB458ECD" {
		t.Error(got)
	}
	if got, _ := HostName([]byte{1, 2, 3, 4, 5, 6, 7, 8}); got != "0102030405060708" {
		t.Error(got)
	}
	r := bytes.NewReader(bytes.Repeat([]byte{0xab, 0x01}, 16))
	h, err := NewHostName(r)
	if err != nil || !regexp.MustCompile(`^[0-9A-F]{12}$`).MatchString(h) {
		t.Error(h, err)
	}
	i, err := NewCommissionableInstanceName(r)
	if err != nil || !regexp.MustCompile(`^[0-9A-F]{16}$`).MatchString(i) || !ValidCommissionableInstanceName(i) {
		t.Error(i, err)
	}
}

// 4.3.1.3 subtypes and 4.3.1.14 browse names: _S3, _L840, _V123, _CM, _T266.
func TestSpecCommissionableSubtypes(t *testing.T) {
	cases := map[Filter]string{
		{FilterShortDiscriminator, 3}:  "_S3._sub._matterc._udp.local",
		{FilterLongDiscriminator, 840}: "_L840._sub._matterc._udp.local",
		{FilterVendorID, 123}:          "_V123._sub._matterc._udp.local",
		{FilterCommissioningMode, 0}:   "_CM._sub._matterc._udp.local",
		{FilterDeviceType, 266}:        "_T266._sub._matterc._udp.local",
		{FilterNone, 0}:                "_matterc._udp.local",
	}
	for f, want := range cases {
		if n, err := ServiceName(f, Commissionable); err != nil || n.String() != want {
			t.Errorf("%+v: %v %v", f, n, err)
		}
	}
}

// 4.3.1.14 second example: the TXT strings of the Kitchen Plug, in the example's order.
func TestSpecCommissionableTXTExample(t *testing.T) {
	c := CommissionableTXT{
		LongDiscriminator:  840,
		VendorID:           dm.Some[uint16](123),
		ProductID:          dm.Some[uint16](456),
		CommissioningMode:  2,
		DeviceType:         dm.Some[uint32](266),
		DeviceName:         "Kitchen Plug",
		PairingHint:        dm.Some[uint16](256),
		PairingInstruction: "5",
	}
	want := []string{"D=840", "VP=123+456", "CM=2", "DT=266", "DN=Kitchen Plug", "PH=256", "PI=5"}
	if got := c.Strings(); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q", got)
	}
	if back := ParseCommissionableTXT(want); !reflect.DeepEqual(back, c) {
		t.Errorf("parse back: %+v", back)
	}
	// First example: D=840 CM=2 only.
	if got := (CommissionableTXT{LongDiscriminator: 840, CommissioningMode: 2}).Strings(); !reflect.DeepEqual(got, []string{"D=840", "CM=2"}) {
		t.Errorf("got %q", got)
	}
}

// 4.3.1.6: VP without a product has no '+'; 4.3.1.10: RI is upper hex, at most 100 characters.
func TestSpecVPAndRI(t *testing.T) {
	got := CommissionableTXT{VendorID: dm.Some[uint16](123), RotatingID: []byte{0x0a, 0xbc}}.Strings()
	if !reflect.DeepEqual(got, []string{"D=0", "VP=123", "CM=0", "RI=0ABC"}) {
		t.Errorf("got %q", got)
	}
	got = CommissionableTXT{RotatingID: make([]byte, 51)}.Strings()
	for _, s := range got {
		if strings.HasPrefix(s, "RI=") {
			t.Error("a 51-byte rotating ID was written")
		}
	}
}

// 4.3.4: examples SII=5300, SAI=1250, SAT=1250, T=6; SII and SAI at most one hour,
// SAT at most 65535 ms; T only in operational records, bit 0 never set.
func TestSpecCommonTXT(t *testing.T) {
	c := CommonTXT{
		SessionIdleInterval:    dm.Some(5300 * time.Millisecond),
		SessionActiveInterval:  dm.Some(1250 * time.Millisecond),
		SessionActiveThreshold: dm.Some(1250 * time.Millisecond),
		TCPClient:              true,
		TCPServer:              true,
	}
	want := []string{"SII=5300", "SAI=1250", "SAT=1250", "T=6"}
	if got := c.Strings(); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q", got)
	}
	if back := ParseOperationalTXT(want); !reflect.DeepEqual(back, c) {
		t.Errorf("parse back %+v", back)
	}
	if got := (CommissionableTXT{CommonTXT: c}).Strings(); slicesContainsPrefix(got, "T=") {
		t.Errorf("T in a commissionable record: %q", got)
	}
	clamped := CommonTXT{
		SessionIdleInterval:    dm.Some(2 * time.Hour),
		SessionActiveInterval:  dm.Some(3600005 * time.Millisecond),
		SessionActiveThreshold: dm.Some(time.Minute + 10*time.Second),
	}.Strings()
	if !reflect.DeepEqual(clamped, []string{"SII=3600000", "SAI=3600000", "SAT=65535"}) {
		t.Errorf("clamped %q", clamped)
	}
}

func slicesContainsPrefix(ss []string, p string) bool {
	for _, s := range ss {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// FuzzTXT: TXT strings from the network parse without panicking, and an
// operational instance name that parses formats back to itself (upper case).
func FuzzTXT(f *testing.F) {
	f.Add([]byte("\x05D=840\x0aVP=123+456\x04CM=2\x07SII=500\x05ICD=1\x03T=6"))
	f.Add([]byte("\x21ABCDEF1234567890-1234567890ABCDEF"))
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := readRData(b, TypeTXT, 0, len(b))
		if err != nil {
			return
		}
		strs := d.(TXT).Strings
		c := ParseCommissionableTXT(strs)
		_ = ParseOperationalTXT(strs)
		_ = c.Strings()
		for _, s := range strs {
			if fid, node, err := ParseOperationalInstanceName(s); err == nil {
				if got := OperationalInstanceName(fid, node); !strings.EqualFold(got, s[:33]) {
					t.Fatalf("%q -> %q", s, got)
				}
			}
		}
	})
}

// Review item 8: D over 12 bits or longer than four digits is ignored (4.3.1.5);
// DN and PI are cut on a UTF-8 boundary (4.3.1.9, 4.3.1.12: valid UTF-8).
func TestSpecDiscriminatorAndUTF8Cut(t *testing.T) {
	for _, v := range []string{"4096", "12345", "65535"} {
		if d := ParseCommissionableTXT([]string{"D=" + v}).LongDiscriminator; d != 0 {
			t.Errorf("D=%s read as %d", v, d)
		}
	}
	if d := ParseCommissionableTXT([]string{"D=4095"}).LongDiscriminator; d != 4095 {
		t.Errorf("D=4095 read as %d", d)
	}
	name := strings.Repeat("a", MaxDeviceNameLen-1) + "ż" // 33 bytes
	got := ParseCommissionableTXT([]string{"DN=" + name}).DeviceName
	if !utf8.ValidString(got) || got != strings.Repeat("a", MaxDeviceNameLen-1) {
		t.Errorf("DN cut to %q", got)
	}
	pi := strings.Repeat("b", MaxPairingInstructionLen-2) + "€" // 129 bytes
	if got := ParseCommissionableTXT([]string{"PI=" + pi}).PairingInstruction; !utf8.ValidString(got) {
		t.Errorf("PI cut inside a character: %q", got[len(got)-3:])
	}
	for _, s := range (CommissionableTXT{DeviceName: name}).Strings() {
		if !utf8.ValidString(s) {
			t.Errorf("written %q", s)
		}
	}
}

// 4.3.2.5, 4.3.2.7: IC=1 comes with the _IC subtype; IC is operational only.
func TestSpecIncompleteCommissioning(t *testing.T) {
	s := OperationalService(1, 2, 5540, CommonTXT{IncompleteCommissioning: dm.Some(true)})
	if !reflect.DeepEqual(s.Subtypes, []string{"_I0000000000000001", "_IC"}) || !reflect.DeepEqual(s.TXT, []string{"IC=1"}) {
		t.Errorf("%v %q", s.Subtypes, s.TXT)
	}
	if c := ParseOperationalTXT([]string{"IC=1"}); c.IncompleteCommissioning != dm.Some(true) {
		t.Error("IC=1 not read")
	}
	if c := ParseOperationalTXT([]string{"IC=2"}); c.IncompleteCommissioning.Present() {
		t.Error("IC=2 accepted")
	}
	s = OperationalService(1, 2, 5540, CommonTXT{IncompleteCommissioning: dm.Some(false)})
	if len(s.Subtypes) != 1 || !reflect.DeepEqual(s.TXT, []string{"IC=0"}) {
		t.Errorf("IC=0: %v %q", s.Subtypes, s.TXT)
	}
	if got := (CommissionableTXT{CommonTXT: CommonTXT{IncompleteCommissioning: dm.Some(true)}}).Strings(); slicesContainsPrefix(got, "IC=") {
		t.Errorf("IC in a commissionable record: %q", got)
	}
}
