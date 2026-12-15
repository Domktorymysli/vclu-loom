package onboarding

import (
	"fmt"
	"strings"
)

// Parse reads a QR code ("MT:" prefix, possibly concatenated) or a Manual
// Pairing Code and validates every payload (connectedhomeip SetupPayload::FromStringRepresentation).
// QR codes are validated in Consume mode, so capability bits reserved today are accepted.
func Parse(s string) ([]Payload, error) {
	if !strings.HasPrefix(s, QRPrefix) {
		p, err := ParseManualCode(s)
		if err != nil {
			return nil, err
		}
		if err := p.ValidateManualCode(); err != nil {
			return nil, err
		}
		return []Payload{p}, nil
	}
	ps, err := ParseQRCode(s)
	if err != nil {
		return nil, err
	}
	for i := range ps {
		if err := ps[i].ValidateQRCode(Consume); err != nil {
			return nil, fmt.Errorf("payload %d: %w", i, err)
		}
	}
	return ps, nil
}
