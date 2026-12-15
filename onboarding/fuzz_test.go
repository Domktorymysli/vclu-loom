package onboarding

// Fuzz targets for every parser of user or camera input. The Base-38 and QR
// targets follow connectedhomeip src/setup_payload/tests/FuzzBase38.cpp,
// FuzzBase38Decode.cpp and FuzzBase38PW.cpp at 3e201930b3019c69194a6cc46f3505584dffdde0.

import (
	"bytes"
	"testing"
)

// FuzzBase38.cpp:21 and FuzzBase38PW.cpp:37 (Base38RoundTripFuzz): decode(encode(b)) == b.
func FuzzBase38RoundTrip(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("Hello World!"))
	f.Add([]byte{0xFF, 0xFF, 0xFF, 0xFF})
	f.Fuzz(func(t *testing.T, b []byte) {
		got, err := DecodeBase38(EncodeBase38(b))
		if err != nil || !bytes.Equal(got, b) {
			t.Fatalf("% X: got % X, %v", b, got, err)
		}
	})
}

// FuzzBase38Decode.cpp:14 and FuzzBase38PW.cpp:18 (Base38DecodeFuzz): no panic;
// here also: the encoding is canonical, so encode(decode(s)) == s.
func FuzzDecodeBase38(f *testing.F) {
	for _, s := range []string{"", "A0", "S6", "OE710", "KKHF3W2S013OPM3EJX11", "M5L90MP500K64J00000", "0\x01"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		b, err := DecodeBase38(s)
		if err == nil && EncodeBase38(b) != s {
			t.Fatalf("%q decodes to % X, which encodes to %q", s, b, EncodeBase38(b))
		}
	})
}

// FuzzBase38PW.cpp:67 (FuzzQRCodeSetupPayloadParser): no panic; here also:
// what parses re-encodes, and re-encoding is stable.
func FuzzParseQRCode(f *testing.F) {
	for _, s := range []string{defaultQRCode, concatQRCode, "MT:M5L90MP500W-GT68D20", "MT:-MOA57ZU02IT2L2BJ00", "MT:", "MT:*"} {
		f.Add(s)
	}
	p := defaultPayloadWithSerial()
	_ = p.SetVendorString(0x81, "Vendor")
	s, _ := p.QRCode()
	f.Add(s)
	f.Fuzz(func(t *testing.T, s string) {
		ps, err := ParseQRCode(s)
		if err != nil {
			return
		}
		for i := range ps {
			_ = ps[i].ValidateQRCode(Consume)
			s1, err := ps[i].QRCodeUnchecked()
			if err != nil {
				continue // a decoded string with a trailing NUL is not written again (tlv)
			}
			again, err := ParseQRCode(s1)
			if err != nil || len(again) != 1 {
				t.Fatalf("%q: re-encoded %q does not parse: %v", s, s1, err)
			}
			s2, err := again[0].QRCodeUnchecked()
			if err != nil || s2 != s1 {
				t.Fatalf("%q: re-encoding unstable: %q then %q (%v)", s, s1, s2, err)
			}
		}
	})
}

// Manual Pairing Codes are typed by users: no panic, and a parsed code
// encodes back to the same digits.
func FuzzParseManualCode(f *testing.F) {
	for _, s := range []string{"34970112332", "745492075300001000013", "6361-0875-3545-3671-4526", "02684354589", "", "8"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		p, err := ParseManualCode(s)
		if err != nil {
			return
		}
		_ = p.ValidateManualCode()
		got, err := p.ManualCodeUnchecked()
		if err != nil || got != NormalizeManualCode(s) {
			t.Fatalf("%q parsed to %+v, encodes to %q (%v)", s, p, got, err)
		}
	})
}

// NFC tags are read from untrusted hardware: no panic.
func FuzzParseNFCRecord(f *testing.F) {
	b, _ := NFCRecord(defaultQRCode)
	f.Add(b)
	f.Add([]byte{0xD1, 0x01, 0x01, 0x55, 0x00})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ParseNFCRecord(b)
	})
}
