package onboarding

import (
	"fmt"
	"strings"
)

// NFC NDEF URI record header (spec 5.1.8, Table 66).
const (
	ndefHeader     = 0xD1 // TNF=0x01, SR=1, MB=1, ME=1
	ndefTypeLength = 0x01
	ndefTypeURI    = 0x55 // "U"
	ndefURINoAbbr  = 0x00
)

// NFCRecord wraps a QR code string in the NDEF URI record of spec Table 66.
func NFCRecord(qr string) ([]byte, error) {
	if !strings.HasPrefix(qr, QRPrefix) {
		return nil, fmt.Errorf("%w: no %q prefix", ErrSyntax, QRPrefix)
	}
	if 1+len(qr) > 0xFF {
		return nil, fmt.Errorf("%w: %d characters do not fit a short NDEF record", ErrLength, len(qr))
	}
	b := []byte{ndefHeader, ndefTypeLength, byte(1 + len(qr)), ndefTypeURI, ndefURINoAbbr}
	return append(b, qr...), nil
}

// ParseNFCRecord reads the record of spec Table 66 and parses the QR code in it.
func ParseNFCRecord(b []byte) ([]Payload, error) {
	if len(b) < 5 {
		return nil, fmt.Errorf("%w: NDEF record of %d bytes", ErrLength, len(b))
	}
	if b[0] != ndefHeader || b[1] != ndefTypeLength || b[3] != ndefTypeURI || b[4] != ndefURINoAbbr {
		return nil, fmt.Errorf("%w: not a Matter NDEF URI record", ErrSyntax)
	}
	if int(b[2]) != len(b)-4 {
		return nil, fmt.Errorf("%w: NDEF payload length %d, have %d bytes", ErrLength, b[2], len(b)-4)
	}
	return ParseQRCode(string(b[5:]))
}
