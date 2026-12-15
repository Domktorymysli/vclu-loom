package cert

import (
	"fmt"
	"time"
	"unicode/utf8"
)

// matterEpoch is the start of epoch-s, 2000-01-01 00:00:00 UTC (spec 7.19.2.4).
var matterEpoch = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

// noExpiry is the X.509 encoding of not-after 0 (spec 6.5.7, RFC 5280 4.1.2.5).
const noExpiry = "99991231235959Z"

// EpochTime converts Matter epoch seconds to time.Time.
func EpochTime(s uint32) time.Time { return matterEpoch.Add(time.Duration(s) * time.Second) }

// ToEpoch converts t to Matter epoch seconds; ok is false outside the 32-bit range.
func ToEpoch(t time.Time) (uint32, bool) {
	d := t.Unix() - matterEpoch.Unix()
	if d < 0 || d > 0xffffffff {
		return 0, false
	}
	return uint32(d), true
}

// encodeTimeDER is UTCTime before 2050 and GeneralizedTime after (RFC 5280 4.1.2.5).
func encodeTimeDER(s uint32, notAfter bool) []byte {
	if notAfter && s == 0 {
		return derElem(tagGeneralized, []byte(noExpiry))
	}
	t := EpochTime(s)
	if t.Year() < 2050 {
		return derElem(tagUTCTime, []byte(t.Format("060102150405Z")))
	}
	return derElem(tagGeneralized, []byte(t.Format("20060102150405Z")))
}

// parseTimeDER reads one Time and returns epoch seconds; only the canonical form round-trips.
func parseTimeDER(r *derReader, notAfter bool) (uint32, error) {
	tag, c, _, ok := r.next()
	if !ok {
		return 0, fmt.Errorf("%w: validity", ErrInvalid)
	}
	var layout string
	switch {
	case tag == tagUTCTime && len(c) == 13:
		layout = "060102150405Z"
	case tag == tagGeneralized && len(c) == 15:
		if string(c) == noExpiry {
			if notAfter {
				return 0, nil
			}
			return 0, fmt.Errorf("%w: not-before %s", ErrInvalid, noExpiry)
		}
		layout = "20060102150405Z"
	default:
		return 0, fmt.Errorf("%w: time encoding", ErrInvalid)
	}
	for _, ch := range c[:len(c)-1] {
		if ch < '0' || ch > '9' {
			return 0, fmt.Errorf("%w: time %q", ErrInvalid, c)
		}
	}
	t, err := time.Parse(layout, string(c))
	if err != nil {
		return 0, fmt.Errorf("%w: time %q", ErrInvalid, c)
	}
	if (tag == tagUTCTime) != (t.Year() < 2050) {
		return 0, fmt.Errorf("%w: time %q in the wrong ASN.1 type", ErrInvalid, c)
	}
	s, ok := ToEpoch(t)
	if !ok || (notAfter && s == 0) {
		return 0, fmt.Errorf("%w: time %q outside epoch-s", ErrInvalid, c)
	}
	return s, nil
}

func validUTF8(b []byte) bool { return utf8.Valid(b) }
