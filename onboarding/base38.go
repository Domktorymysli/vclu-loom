package onboarding

import "fmt"

// base38Alphabet is spec Table 61.
const base38Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-."

// base38Chars is the encoded length of a chunk of 1, 2 or 3 bytes (spec 5.1.3.1, Method).
var base38Chars = [4]int{0, 2, 4, 5}

// EncodeBase38 encodes b in chunks of 3 bytes, least significant character first.
func EncodeBase38(b []byte) string {
	out := make([]byte, 0, len(b)/3*5+len(b)%3*2)
	for len(b) > 0 {
		n := min(len(b), 3)
		var v uint32
		for i := range n {
			v |= uint32(b[i]) << (8 * i)
		}
		for range base38Chars[n] {
			out = append(out, base38Alphabet[v%38])
			v /= 38
		}
		b = b[n:]
	}
	return string(out)
}

// DecodeBase38 reverses EncodeBase38; a chunk that does not fit its byte count is an error.
func DecodeBase38(s string) ([]byte, error) {
	out := make([]byte, 0, len(s)/5*3+2)
	for len(s) > 0 {
		var chars, n int
		switch {
		case len(s) >= 5:
			chars, n = 5, 3
		case len(s) == 4:
			chars, n = 4, 2
		case len(s) == 2:
			chars, n = 2, 1
		default:
			return nil, fmt.Errorf("%w: Base-38 chunk of %d characters", ErrLength, len(s))
		}
		var v uint32
		for i := chars - 1; i >= 0; i-- {
			d := base38Value(s[i])
			if d < 0 {
				return nil, fmt.Errorf("%w: %q is not Base-38", ErrSyntax, s[i])
			}
			v = v*38 + uint32(d)
		}
		if v>>(8*n) != 0 {
			return nil, fmt.Errorf("%w: Base-38 chunk %q does not fit %d bytes", ErrInvalid, s[:chars], n)
		}
		for range n {
			out = append(out, byte(v))
			v >>= 8
		}
		s = s[chars:]
	}
	return out, nil
}

func base38Value(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'A' && c <= 'Z':
		return int(c-'A') + 10
	case c == '-':
		return 36
	case c == '.':
		return 37
	}
	return -1
}
