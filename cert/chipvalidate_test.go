package cert

// Ports of the validation tests of connectedhomeip src/credentials/tests/TestChipCert.cpp
// (commit 3e201930b301): ChipCertificateSet path building, validity policies, usages.

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func utc(y int, m time.Month, d int, hms ...int) time.Time {
	h := append(hms, 0, 0, 0)
	return time.Date(y, m, d, h[0], h[1], h[2], 0, time.UTC)
}

// load is ChipCertificateSet::LoadCert: decode, then both key identifiers are required.
func load(b []byte) (*Cert, error) {
	c, err := ParseTLV(b)
	if err != nil {
		return nil, err
	}
	var s Set
	return c, s.Add(c, false)
}

// TestChipCert_ChipCertLoad_ErrorCases, TestChipCert.cpp:236.
func TestCHIPChipCertLoadErrorCases(t *testing.T) {
	for _, n := range listN(t, "gTestCert_ChipCertLoad_ErrorCases", 40) {
		if _, err := load(vec(t, n).data); !isEncodingError(err) {
			t.Errorf("%s (%v) loaded", n, vec(t, n))
		}
	}
}

// TestChipCert_ValidateChipRCAC_ErrorCases, TestChipCert.cpp:255.
func TestCHIPValidateChipRCACErrorCases(t *testing.T) {
	for _, n := range listN(t, "gTestCert_ValidateChipRCAC_ErrorCases", 84) {
		if err := ValidateRCACTLV(vec(t, n).data); err == nil {
			t.Errorf("%s (%v) accepted", n, vec(t, n))
		}
	}
}

// TestChipCert_GetCertType_ErrorCases, TestChipCert.cpp:266.
func TestCHIPGetCertTypeErrorCases(t *testing.T) {
	for _, n := range listN(t, "gTestCert_GetCertType_ErrorCases", 12) {
		c, err := load(vec(t, n).data)
		if n == "sChipTest_RCAC_Subject_MatterId_Missing_Cert_CHIP" {
			// Its subject is empty: CHIP loads it, spec 6.5.2 (subject LIST [length 1..]) does not.
			if !errors.Is(err, ErrInvalid) {
				t.Errorf("%s: %v, want ErrInvalid", n, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: load: %v", n, err)
			continue
		}
		if typ, err := c.Type(); err == nil && typ != TypeNotSpecified {
			t.Errorf("%s: type %v", n, typ)
		}
	}
}

type loadFlags uint8

const (
	trustAnchor loadFlags = 1 << iota
	noTBS                 // sNullDecodeFlag on a non-anchor: chip has no TBS hash
	supIsCA
	supKeyUsage
	supKeyCertSign
	pathLenZero
)

type inputCert struct {
	name  string
	flags loadFlags
}

func loadSet(t *testing.T, in []inputCert) *Set {
	t.Helper()
	s := &Set{}
	for _, ic := range in {
		c := chipCert(t, ic.name)
		for i := range c.Extensions {
			e := &c.Extensions[i]
			switch {
			case ic.flags&supIsCA != 0 && e.Kind == ExtBasicConstraints:
				e.IsCA = false
			case ic.flags&supKeyCertSign != 0 && e.Kind == ExtKeyUsage:
				e.KeyUsage &^= KeyCertSign
			case ic.flags&pathLenZero != 0 && e.Kind == ExtBasicConstraints:
				e.PathLen = 0
			}
		}
		if ic.flags&supKeyUsage != 0 {
			var ex []Extension
			for _, e := range c.Extensions {
				if e.Kind != ExtKeyUsage {
					ex = append(ex, e)
				}
			}
			c.Extensions = ex
		}
		if err := s.Add(c, ic.flags&trustAnchor != 0); err != nil {
			t.Fatalf("%s: %v", ic.name, err)
		}
	}
	return s
}

func nodeOpts(at time.Time) VerifyOptions {
	return VerifyOptions{Now: at, KeyUsage: DigitalSignature, KeyPurposes: []KeyPurpose{ServerAuth, ClientAuth}}
}

// TestChipCert_CertValidation, TestChipCert.cpp:380. The "lack of TBS hash" case has no
// counterpart: a parsed Cert always has its TBSCertificate.
func TestCHIPCertValidation(t *testing.T) {
	const ta, x = trustAnchor, loadFlags(0)
	cases := []struct {
		line    int
		subject int
		typ     Type
		want    error
		found   int
		anchor  int
		in      []inputCert
	}{
		{line: 427, subject: 2, want: nil, found: 2, anchor: 0, in: []inputCert{{"Root01", ta}, {"ICA01", x}, {"Node01_01", x}}},
		{line: 430, subject: 1, want: nil, found: 1, anchor: 0, in: []inputCert{{"Root01", ta}, {"Node01_01", x}, {"ICA01", x}}},
		{line: 433, subject: 0, want: nil, found: 0, anchor: 2, in: []inputCert{{"Node01_01", x}, {"ICA01", x}, {"Root01", ta}}},
		{line: 438, subject: 0, want: nil, found: 0, anchor: 1, in: []inputCert{{"Node01_02", x}, {"Root01", ta}}},
		{line: 440, subject: 0, want: nil, found: 0, anchor: 2, in: []inputCert{{"Node01_02", x}, {"ICA01", x}, {"Root01", ta}}},
		{line: 443, subject: 0, want: nil, found: 0, anchor: 3, in: []inputCert{{"Node01_02", x}, {"ICA01", x}, {"Root02", ta}, {"Root01", ta}}},
		{line: 449, subject: 2, want: nil, found: 2, anchor: 0, in: []inputCert{{"Root02", ta}, {"ICA02", x}, {"Node02_01", x}}},
		{line: 452, subject: 1, want: nil, found: 1, anchor: 0, in: []inputCert{{"Root02", ta}, {"Node02_01", x}, {"ICA02", x}}},
		{line: 455, subject: 0, want: nil, found: 0, anchor: 2, in: []inputCert{{"Node02_01", x}, {"ICA02", x}, {"Root02", ta}}},
		{line: 458, subject: 0, want: nil, found: 0, anchor: 2, in: []inputCert{{"Node02_02", x}, {"ICA02", x}, {"Root02", ta}}},
		{line: 461, subject: 0, want: nil, found: 0, anchor: 2, in: []inputCert{{"Node02_03", x}, {"ICA02", x}, {"Root02", ta}}},
		{line: 464, subject: 0, want: nil, found: 0, anchor: 2, in: []inputCert{{"Node02_04", x}, {"ICA02", x}, {"Root02", ta}}},
		{line: 467, subject: 0, want: nil, found: 0, anchor: 2, in: []inputCert{{"Node02_05", x}, {"ICA02", x}, {"Root02", ta}}},
		{line: 470, subject: 0, want: nil, found: 0, anchor: 2, in: []inputCert{{"Node02_06", x}, {"ICA02", x}, {"Root02", ta}}},
		{line: 475, subject: 0, want: ErrUsage, in: []inputCert{{"Node02_07", x}, {"ICA02", x}, {"Root02", ta}}},
		{line: 480, subject: 2, want: nil, found: 2, anchor: 1, in: []inputCert{{"Root01", x}, {"Root01", ta}, {"Node01_01", x}, {"ICA01", x}}},
		{line: 486, subject: 2, want: nil, found: 2, anchor: 1, in: []inputCert{{"Root02", ta}, {"Root01", ta}, {"Node01_01", x}, {"ICA01", x}}},
		{line: 492, subject: 1, want: ErrCANotFound, in: []inputCert{{"Root01", ta}, {"Node01_01", x}}},
		{line: 494, subject: 2, want: ErrCANotFound, in: []inputCert{{"Root01", ta}, {"ICA02", x}, {"Node01_01", x}}},
		{line: 499, subject: 1, want: ErrCANotFound, in: []inputCert{{"ICA01", x}, {"Node01_01", x}}},
		{line: 501, subject: 1, want: ErrCANotFound, in: []inputCert{{"Root02", ta}, {"Node01_01", x}, {"ICA01", x}}},
		{line: 511, subject: 1, want: ErrCANotFound, in: []inputCert{{"Root01", x}, {"Node01_01", x}, {"ICA01", x}}},
		{line: 516, subject: 2, want: ErrCANotFound, in: []inputCert{{"Root01", ta}, {"ICA01", supIsCA}, {"Node01_01", x}}},
		{line: 521, subject: 2, want: ErrCANotFound, in: []inputCert{{"Root01", ta}, {"ICA01", supKeyUsage}, {"Node01_01", x}}},
		{line: 526, subject: 2, want: ErrCANotFound, in: []inputCert{{"Root01", ta}, {"ICA01", supKeyCertSign}, {"Node01_01", x}}},
		{line: 531, subject: 2, want: ErrCANotFound, in: []inputCert{{"Root01", ta | pathLenZero}, {"ICA01", x}, {"Node01_01", x}}},
		{line: 536, subject: 2, typ: TypeNode, want: nil, found: 2, anchor: 0, in: []inputCert{{"Root01", ta}, {"ICA01", x}, {"Node01_01", x}}},
		{line: 541, subject: 2, typ: TypeICA, want: ErrWrongType, in: []inputCert{{"Root01", ta}, {"ICA01", x}, {"Node01_01", x}}},
	}
	for _, tc := range cases {
		s := loadSet(t, tc.in)
		opts := nodeOpts(utc(2021, 1, 1))
		opts.Type = tc.typ
		subj := s.Cert(tc.subject)
		got, anchor, err := s.Find(subj.Subject, subj.SubjectKeyID(), opts)
		if tc.want != nil {
			if !errors.Is(err, tc.want) {
				t.Errorf("line %d: %v, want %v", tc.line, err, tc.want)
			}
			continue
		}
		if err != nil || got != s.Cert(tc.found) || anchor != s.Cert(tc.anchor) {
			t.Errorf("line %d: %v, found %p anchor %p", tc.line, err, got, anchor)
		}
	}
}

var chipSet01 = []inputCert{{"Root01", trustAnchor}, {"ICA01", 0}, {"Node01_01", 0}}

type validityCase struct {
	at, lkgt                time.Time
	def, strict, lkgtPolicy error
	line                    int
}

// TestChipCert_CertValidTime, TestChipCert.cpp:593.
func TestCHIPCertValidTime(t *testing.T) {
	cases := []validityCase{
		{line: 614, def: nil, strict: ErrExpired, lkgtPolicy: nil},
		{line: 627, at: utc(2020, 1, 3), def: ErrNotYetValid, strict: ErrNotYetValid, lkgtPolicy: ErrNotYetValid},
		{line: 643, at: utc(2020, 10, 15, 14, 23, 42), def: ErrNotYetValid, strict: ErrNotYetValid, lkgtPolicy: ErrNotYetValid},
		{line: 659, at: utc(2020, 10, 15, 14, 23, 43)},
		{line: 675, at: utc(2022, 2, 23, 12, 30, 1)},
		{line: 691, at: utc(2040, 10, 15, 14, 23, 42)},
		{line: 707, at: utc(2040, 10, 15, 14, 23, 43), def: ErrExpired, strict: ErrExpired, lkgtPolicy: ErrExpired},
		{line: 723, at: utc(2042, 4, 25), def: ErrExpired, strict: ErrExpired, lkgtPolicy: ErrExpired},
		{line: 741, lkgt: utc(2020, 1, 3)},
		{line: 759, lkgt: utc(2020, 10, 15, 14, 23, 42)},
		{line: 775, lkgt: utc(2020, 10, 15, 14, 23, 43)},
		{line: 791, lkgt: utc(2022, 2, 23, 12, 30, 1)},
		{line: 807, lkgt: utc(2040, 10, 15, 14, 23, 42)},
		{line: 823, lkgt: utc(2040, 10, 15, 14, 23, 43), def: nil, strict: ErrExpired, lkgtPolicy: ErrExpired},
		{line: 839, lkgt: utc(2042, 4, 25), def: nil, strict: ErrExpired, lkgtPolicy: ErrExpired},
	}
	s := loadSet(t, chipSet01)
	leaf := s.Cert(2)
	for _, tc := range cases {
		for _, p := range []struct {
			name   string
			policy ValidityPolicy
			want   error
		}{{"default", nil, tc.def}, {"strict", StrictPolicy, tc.strict}, {"lkgt", LastKnownGoodPolicy, tc.lkgtPolicy}} {
			opts := nodeOpts(tc.at)
			opts.LastKnownGood, opts.Policy = tc.lkgt, p.policy
			if _, err := s.Validate(leaf, opts); !errors.Is(err, p.want) || (p.want == nil && err != nil) {
				t.Errorf("line %d %s policy: %v, want %v", tc.line, p.name, err, p.want)
			}
		}
	}
}

// TestChipCert_ValidateChipRCAC, TestChipCert.cpp:859.
func TestCHIPValidateChipRCAC(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"Root01", nil}, {"Root02", nil}, {"ICA01", ErrWrongType}, {"ICA02", ErrWrongType}, {"ICA01_1", ErrWrongType},
		{"FWSign01", ErrWrongType}, {"Node01_01", ErrWrongType}, {"Node02_08", ErrWrongType},
	} {
		if err := ValidateRCACTLV(chipTLV(t, tc.name)); !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
}

// TestChipCert_CertValidityPolicyInjection, TestChipCert.cpp:914.
func TestCHIPCertValidityPolicyInjection(t *testing.T) {
	accept := func(*Cert, int, ValidityResult) error { return nil }
	reject := func(*Cert, int, ValidityResult) error { return ErrExpired }
	s := loadSet(t, chipSet01)
	leaf := s.Cert(2)
	for _, tc := range []struct {
		line                    int
		at, lkgt                time.Time
		def, strict, lkgtPolicy error
	}{
		{line: 939, def: nil, strict: ErrExpired, lkgtPolicy: nil},
		{line: 961, at: utc(2020, 1, 3), def: ErrNotYetValid, strict: ErrNotYetValid, lkgtPolicy: ErrNotYetValid},
		{line: 983, lkgt: utc(2020, 1, 3)},
		{line: 1002, at: utc(2022, 2, 23, 12, 30, 1)},
		{line: 1021, lkgt: utc(2022, 2, 23, 12, 30, 1)},
		{line: 1044, at: utc(2042, 4, 25), def: ErrExpired, strict: ErrExpired, lkgtPolicy: ErrExpired},
		{line: 1067, lkgt: utc(2042, 4, 25), def: nil, strict: ErrExpired, lkgtPolicy: ErrExpired},
	} {
		for _, p := range []struct {
			name   string
			policy ValidityPolicy
			want   error
			any    bool
		}{
			{"default", nil, tc.def, false}, {"strict", StrictPolicy, tc.strict, false},
			{"lkgt", LastKnownGoodPolicy, tc.lkgtPolicy, false}, {"accept", accept, nil, false}, {"reject", reject, nil, true},
		} {
			opts := nodeOpts(tc.at)
			opts.LastKnownGood, opts.Policy = tc.lkgt, p.policy
			_, err := s.Validate(leaf, opts)
			switch {
			case p.any && err == nil:
				t.Errorf("line %d %s: accepted", tc.line, p.name)
			case !p.any && (!errors.Is(err, p.want) || (p.want == nil && err != nil)):
				t.Errorf("line %d %s: %v, want %v", tc.line, p.name, err, p.want)
			}
		}
	}
}

// TestChipCert_CertUsage, TestChipCert.cpp:1103.
func TestCHIPCertUsage(t *testing.T) {
	const (
		DS, NR, KE, DE, KA, KC, CR, EO, DO = DigitalSignature, NonRepudiation, KeyEncipherment, DataEncipherment,
			KeyAgreement, KeyCertSign, CRLSign, EncipherOnly, DecipherOnly
	)
	SA, CA, CS, EP, TS := ServerAuth, ClientAuth, CodeSigning, EmailProtection, TimeStamping
	kp := func(p ...KeyPurpose) []KeyPurpose { return p }
	cases := []struct {
		idx int
		ku  KeyUsage
		kp  []KeyPurpose
		ok  bool
	}{
		{2, DS, nil, true}, {2, NR, nil, false}, {2, KE, nil, false}, {2, DE, nil, false}, {2, KA, nil, false},
		{2, KC, nil, false}, {2, CR, nil, false}, {2, EO, nil, false}, {2, DO, nil, false},
		{2, DS | NR, nil, false}, {2, DS | KE, nil, false}, {2, DS | DE, nil, false}, {2, DS | KA, nil, false},
		{2, DS | KC, nil, false}, {2, DS | CR, nil, false}, {2, DS | EO, nil, false}, {2, DS | DO, nil, false},

		{1, DS, nil, false}, {1, NR, nil, false}, {1, KE, nil, false}, {1, DE, nil, false}, {1, KA, nil, false},
		{1, KC, nil, true}, {1, CR, nil, true}, {1, EO, nil, false}, {1, DO, nil, false},
		{1, KC | DS, nil, false}, {1, KC | NR, nil, false}, {1, KC | KE, nil, false}, {1, KC | DE, nil, false},
		{1, KC | KA, nil, false}, {1, KC | CR, nil, true}, {1, KC | EO, nil, false}, {1, KC | DO, nil, false},

		{2, 0, kp(SA), true}, {2, 0, kp(CA), true}, {2, 0, kp(CS), false}, {2, 0, kp(EP), false}, {2, 0, kp(TS), false},
		{2, 0, kp(SA, CA), true}, {2, 0, kp(SA, CS), false}, {2, 0, kp(SA, EP), false}, {2, 0, kp(SA, TS), false},

		{1, 0, kp(SA), false}, {1, 0, kp(CA), false}, {1, 0, kp(CS), false}, {1, 0, kp(EP), false}, {1, 0, kp(TS), false},
		{1, 0, kp(SA, CA), false}, {1, 0, kp(SA, CS), false}, {1, 0, kp(SA, EP), false}, {1, 0, kp(SA, TS), false},

		{2, DS | NR, kp(SA, CA), false}, {2, DS, kp(SA, CS), false}, {2, DS | KE, kp(SA, CA), false}, {2, DS, kp(SA, CA), true},
	}
	s := loadSet(t, chipSet01)
	for i, tc := range cases {
		opts := VerifyOptions{Now: utc(2020, 10, 16), KeyUsage: tc.ku, KeyPurposes: tc.kp}
		_, err := s.Validate(s.Cert(tc.idx), opts)
		if tc.ok != (err == nil) || (err != nil && !errors.Is(err, ErrUsage)) {
			t.Errorf("case %d of sUsageTestCases: %v", i, err)
		}
	}
}

// TestChipCert_DecodingOptions, TestChipCert.cpp:1305: the self-signed root verifies.
// Trust-anchor and TBS-hash decode flags have no counterpart (Set.Add and Cert.TBS).
func TestCHIPDecodingOptions(t *testing.T) {
	c := chipCert(t, "Root01")
	if err := c.VerifySignature(c.PublicKey); err != nil {
		t.Fatal(err)
	}
}

// TestChipCert_LoadDuplicateCerts, TestChipCert.cpp:1333.
func TestCHIPLoadDuplicateCerts(t *testing.T) {
	s := loadSet(t, []inputCert{{"Root01", trustAnchor}, {"ICA01", 0}})
	for _, ic := range []inputCert{{"Root01", trustAnchor}, {"ICA01", 0}} {
		if err := s.Add(chipCert(t, ic.name), ic.flags&trustAnchor != 0); err != nil || s.Len() != 2 {
			t.Fatalf("%s again: %v, %d certs", ic.name, err, s.Len())
		}
	}
	if err := s.Add(chipCert(t, "Node01_01"), false); err != nil || s.Len() != 3 {
		t.Fatalf("Node01_01: %v, %d certs", err, s.Len())
	}
}

// CHIPCert_unit_test_vectors.{h,cpp}: the fabric-table hierarchies (used by TestFabricTable,
// which is out of scope here) decode, round-trip through DER and chain as the header draws them.
func TestCHIPUnitTestVectors(t *testing.T) {
	get := func(n string) *Cert {
		c, err := ParseTLV(vec(t, "UnitTest_"+n+"_crt").data)
		if err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		der, err := c.EncodeDER()
		if err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		if back, err := ConvertDERToTLV(der); err != nil || !bytes.Equal(back, vec(t, "UnitTest_"+n+"_crt").data) {
			t.Errorf("%s: round trip %v", n, err)
		}
		// The _pem arrays hold the public key followed by the private key.
		if !bytes.Equal(c.PublicKey, vec(t, "UnitTest_"+n+"_pem").data[:65]) {
			t.Errorf("%s: public key", n)
		}
		return c
	}
	for _, ch := range [][3]string{
		{"RootA", "IA_A1", "NodeA1"}, {"RootA", "IA_A1", "NodeA2"}, {"RootA", "IA_A2", "NodeA3"}, {"RootA", "", "NodeA4"},
		{"RootB", "IA_B1", "NodeB1"}, {"JF_Root_A", "JF_IA_A", "JF_Node_A"}, {"JF_Root_B", "JF_IA_B", "JF_Node_B"},
	} {
		var icac *Cert
		if ch[1] != "" {
			icac = get(ch[1])
		}
		if _, err := VerifyOperational(get(ch[0]), icac, get(ch[2]), VerifyOptions{}); err != nil {
			t.Errorf("%v: %v", ch, err)
		}
	}
	if _, err := VerifyOperational(get("RootB"), get("IA_A1"), get("NodeA1"), VerifyOptions{}); err == nil {
		t.Error("NodeA1 verified under RootB")
	}
}
