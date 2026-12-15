package onboarding

// Verhoeff check digit over decimal strings (spec 5.1.4.1, Check Digit; [Verhoeff]).
// Tables as in connectedhomeip src/lib/support/verhoeff/Verhoeff10.cpp.

var verhoeffD = [10][10]uint8{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
	{1, 2, 3, 4, 0, 6, 7, 8, 9, 5},
	{2, 3, 4, 0, 1, 7, 8, 9, 5, 6},
	{3, 4, 0, 1, 2, 8, 9, 5, 6, 7},
	{4, 0, 1, 2, 3, 9, 5, 6, 7, 8},
	{5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
	{6, 5, 9, 8, 7, 1, 0, 4, 3, 2},
	{7, 6, 5, 9, 8, 2, 1, 0, 4, 3},
	{8, 7, 6, 5, 9, 3, 2, 1, 0, 4},
	{9, 8, 7, 6, 5, 4, 3, 2, 1, 0},
}

// verhoeffPerm is the base permutation; position i applies it i times.
var verhoeffPerm = [10]uint8{1, 5, 7, 6, 2, 8, 3, 0, 9, 4}

// verhoeffInv is the inverse in the dihedral group D5.
var verhoeffInv = [10]uint8{0, 4, 3, 2, 1, 5, 6, 7, 8, 9}

// verhoeffCheckDigit returns the check digit for s, or false if s has a non-digit.
func verhoeffCheckDigit(s string) (byte, bool) {
	c := uint8(0)
	for i := 1; i <= len(s); i++ {
		ch := s[len(s)-i]
		if ch < '0' || ch > '9' {
			return 0, false
		}
		p := ch - '0'
		for range i % 8 {
			p = verhoeffPerm[p]
		}
		c = verhoeffD[c][p]
	}
	return '0' + verhoeffInv[c], true
}

// verhoeffValid reports whether the last digit of s is the check digit of the rest.
func verhoeffValid(s string) bool {
	if len(s) == 0 {
		return false
	}
	d, ok := verhoeffCheckDigit(s[:len(s)-1])
	return ok && d == s[len(s)-1]
}
