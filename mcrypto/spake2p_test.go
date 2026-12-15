package mcrypto

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/big"
	mrand "math/rand/v2"
	"testing"
)

// connectedhomeip SPAKE2P_RFC_test_vectors.h (SPAKE2+ draft-01 P256-SHA256-HKDF vectors), run as
// TestChipCryptoPAL.cpp TestSPAKE2P_RFC (line 2473): both roles, byte for byte through
// X, Y, Z, V, Ka, Ke, KcA, KcB and both confirmation MACs.
func TestCHIPSPAKE2PRFC(t *testing.T) {
	f := loadC(t, "SPAKE2P_RFC_test_vectors.h")
	vs := f.vectors(t, "rfc_tvs")
	traced := 0
	for _, v := range vs {
		ctx := v.b("context", "context_len")
		idP, idV := v.b("prover_identity", "prover_identity_len"), v.b("verifier_identity", "verifier_identity_len")
		w0, w1 := v.b("w0", "w0_len"), v.b("w1", "w1_len")
		X, Y := v.b("X", "X_len"), v.b("Y", "Y_len")

		p, err := newProver(ctx, idP, idV, w0, w1)
		if err != nil {
			t.Fatal(err)
		}
		p.trace = func(z, vv []byte, k spakeKeys) { traced++; checkSpakeState(t, v, "prover", z, vv, k) }
		pA, err := p.pa(bytes.NewReader(v.b("x", "x_len")))
		if err != nil || !bytes.Equal(pA, X) {
			t.Errorf("%s: pA = %x, %v", v, pA, err)
		}

		L, err := ComputeL(w1)
		if err != nil || !bytes.Equal(L, v.b("L", "L_len")) {
			t.Errorf("%s: L = %x, %v", v, L, err)
		}
		ver, err := newVerifier(ctx, idP, idV, w0, v.b("L", "L_len"))
		if err != nil {
			t.Fatal(err)
		}
		ver.trace = func(z, vv []byte, k spakeKeys) { traced++; checkSpakeState(t, v, "verifier", z, vv, k) }
		pB, cB, err := ver.respond(bytes.NewReader(v.b("y", "y_len")), X)
		if err != nil || !bytes.Equal(pB, Y) || !bytes.Equal(cB, v.b("MAC_KcB", "MAC_KcB_len")) {
			t.Errorf("%s: Respond = %x, %x, %v", v, pB, cB, err)
		}

		cA, ke, err := p.Finish(Y, v.b("MAC_KcB", "MAC_KcB_len"))
		if err != nil || !bytes.Equal(cA, v.b("MAC_KcA", "MAC_KcA_len")) || !bytes.Equal(ke, v.b("Ke", "Ke_len")) {
			t.Errorf("%s: prover Finish = %x, %x, %v", v, cA, ke, err)
		}

		ke, err = ver.Finish(v.b("MAC_KcA", "MAC_KcA_len"))
		if err != nil || !bytes.Equal(ke, v.b("Ke", "Ke_len")) {
			t.Errorf("%s: verifier Finish = %x, %v", v, ke, err)
		}
	}
	if len(vs) != 4 || traced != 8 {
		t.Errorf("%d vectors, %d traced states; want 4 and 8", len(vs), traced)
	}
}

func checkSpakeState(t *testing.T, v vec, role string, z, vv []byte, k spakeKeys) {
	t.Helper()
	for _, c := range []struct {
		name string
		got  []byte
	}{{"Z", z}, {"V", vv}, {"Ka", k.ka}, {"Ke", k.ke}, {"KcA", k.kcA}, {"KcB", k.kcB}} {
		if want := v.b(c.name, c.name+"_len"); !bytes.Equal(c.got, want) {
			t.Errorf("%s: %s %s = %x, want %x", v, role, c.name, c.got, want)
		}
	}
}

// Test Set #01 of connectedhomeip src/protocols/secure_channel/tests/TestPASESession.cpp
// (sTestSpake2p01_PinCode line 67, salt line 69, sTestSpake2p01_PASEVerifier line 71), the
// same verifier as src/include/platform/TestOnlyCommissionableDataProvider.h (salt line 58,
// verifier line 74): passcode 20202021, 1000 iterations, salt "SPAKE2P Key Salt".
func TestCHIPPASEVerifier(t *testing.T) {
	salt := hx("53 50 41 4B 45 32 50 20 4B 65 79 20 53 61 6C 74")
	w0, L, err := PAKEVerifier(20202021, salt, 1000)
	if err != nil {
		t.Fatal(err)
	}
	wantW0 := hx("B96170AAE803346884724FE9A3B287C30330C2A660375D17BB205A8CF1AECB35")
	wantL := hx("0457F8AB79EE253AB6A8E46BB09E543AE422736DE501E3DB37D441FE344920D0" +
		"9548E4C18240630C4FF4913C53513839B7C07FCC0627A1B8573A149FCD1FA466CF")
	if !bytes.Equal(w0, wantW0) || !bytes.Equal(L, wantL) {
		t.Errorf("verifier = %x || %x", w0, L)
	}
	// and the commissioner's w1 gives the same L
	w0i, w1, err := PAKEValues(20202021, salt, 1000)
	if err != nil || !bytes.Equal(w0i, wantW0) {
		t.Fatalf("PAKEValues w0 = %x, %v", w0i, err)
	}
	if l, _ := ComputeL(w1); !bytes.Equal(l, wantL) {
		t.Errorf("L from w1 = %x", l)
	}
}

// Spec 3.10: M and N as listed (compressed SEC 1) are on the curve and re-encode to the same bytes.
func TestSpecSPAKEPoints(t *testing.T) {
	for name, c := range map[string]struct {
		p   point
		hex string
	}{"M": {spakeM, spakeMHex}, "N": {spakeN, spakeNHex}} {
		u, err := c.p.encode()
		if err != nil || ValidatePublicKey(u) != nil {
			t.Fatalf("%s: %x, %v", name, u, err)
		}
		comp := append([]byte{2 | byte(c.p.y.Bit(0))}, u[1:33]...)
		if hex.EncodeToString(comp) != c.hex {
			t.Errorf("%s re-encodes as %x", name, comp)
		}
	}
}

// connectedhomeip SPAKE2P_POINT_VALID, _POINT_RW, _POINT_MUL, _POINT_MUL_ADD and _FE_RW
// vectors, run as TestSPAKE2P_spake2p_PointIsValid (line 2423), _PointLoadWrite (2391),
// _PointMul (2309), _PointMulAdd (2347) and _FELoadWrite (2249).
func TestCHIPSPAKE2PPrimitives(t *testing.T) {
	counts := map[string]int{}

	f := loadC(t, "SPAKE2P_POINT_VALID_test_vectors.h")
	for _, v := range f.vectors(t, "point_valid_tvs") {
		_, err := decodePoint(v.b("point", "point_len"))
		if (err == nil) != (v.n("valid") == 1) {
			t.Errorf("%s: decode err = %v, valid = %d", v, err, v.n("valid"))
		}
		counts["valid"]++
	}

	f = loadC(t, "SPAKE2P_POINT_RW_test_vectors.h")
	for _, v := range f.vectors(t, "point_rw_tvs") {
		in := v.b("point", "point_len")
		p, err := decodePoint(in)
		if err != nil {
			t.Errorf("%s: %v", v, err)
			continue
		}
		if out, _ := p.encode(); !bytes.Equal(out, in) {
			t.Errorf("%s: encode = %x", v, out)
		}
		counts["rw"]++
	}

	f = loadC(t, "SPAKE2P_POINT_MUL_test_vectors.h")
	for _, v := range f.vectors(t, "point_mul_tvs") {
		p, err := decodePoint(v.b("point", "point_len"))
		if err != nil {
			t.Errorf("%s: %v", v, err)
			continue
		}
		out, err := p.mul(scalar(v.b("scalar", "scalar_len"))).encode()
		if err != nil || !bytes.Equal(out, v.b("out_point", "out_point_len")) {
			t.Errorf("%s: k*P = %x, %v", v, out, err)
		}
		counts["mul"]++
	}

	f = loadC(t, "SPAKE2P_POINT_MUL_ADD_test_vectors.h")
	for _, v := range f.vectors(t, "point_muladd_tvs") {
		p, err1 := decodePoint(v.b("point1", "point1_len"))
		q, err2 := decodePoint(v.b("point2", "point2_len"))
		if err1 != nil || err2 != nil {
			t.Errorf("%s: %v %v", v, err1, err2)
			continue
		}
		out, err := mulAdd(p, scalar(v.b("scalar1", "scalar1_len")), q, scalar(v.b("scalar2", "scalar2_len"))).encode()
		if err != nil || !bytes.Equal(out, v.b("out_point", "out_point_len")) {
			t.Errorf("%s: a*P + b*Q = %x, %v", v, out, err)
		}
		counts["muladd"]++
	}

	f = loadC(t, "SPAKE2P_FE_RW_test_vectors.h")
	for _, v := range f.vectors(t, "fe_rw_tvs") {
		if got := scalar(v.b("fe_in", "fe_in_len")); !bytes.Equal(got, v.b("fe_out", "fe_out_len")) {
			t.Errorf("%s: scalar = %x", v, got)
		}
		counts["fe"]++
	}

	want := map[string]int{"valid": 40, "rw": 10, "mul": 20, "muladd": 20, "fe": 7}
	for k, n := range want {
		if counts[k] != n {
			t.Errorf("%s: %d vectors, want %d", k, counts[k], n)
		}
	}
}

// pase runs both roles with the given passcodes and returns the prover's and verifier's results.
func pase(t *testing.T, proverPasscode, verifierPasscode uint32) (keP, keV []byte, proverErr, verifierErr error) {
	t.Helper()
	salt := []byte("SPAKE2P Key Salt")
	ctx := PAKEContext([]byte("request"), []byte("response"))
	w0, w1, err := PAKEValues(proverPasscode, salt, 1000)
	if err != nil {
		t.Fatal(err)
	}
	vw0, L, err := PAKEVerifier(verifierPasscode, salt, 1000)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := NewProver(ctx, w0, w1)
	v, _ := NewVerifier(ctx, vw0, L)
	pA, err := p.PA()
	if err != nil {
		t.Fatal(err)
	}
	pB, cB, err := v.Respond(pA)
	if err != nil {
		t.Fatal(err)
	}
	cA, keP, proverErr := p.Finish(pB, cB)
	if proverErr != nil {
		return nil, nil, proverErr, nil
	}
	keV, verifierErr = v.Finish(cA)
	return keP, keV, nil, verifierErr
}

func TestPASEEndToEnd(t *testing.T) {
	keP, keV, perr, verr := pase(t, 20202021, 20202021)
	if perr != nil || verr != nil || len(keP) != 16 || !bytes.Equal(keP, keV) {
		t.Fatalf("matching passcodes: %v, %v, %x, %x", perr, verr, keP, keV)
	}
	// a wrong passcode is caught by the prover when it checks cB
	if _, _, perr, _ := pase(t, 20202021, 20202022); !errors.Is(perr, ErrAuth) {
		t.Errorf("wrong passcode: prover err = %v", perr)
	}
}

func TestPASENegative(t *testing.T) {
	salt := []byte("SPAKE2P Key Salt")
	w0, w1, _ := PAKEValues(20202021, salt, 1000)
	_, L, _ := PAKEVerifier(20202021, salt, 1000)
	ctx := PAKEContext(nil, nil)

	// a verifier that gets a wrong cA releases no key
	p, _ := NewProver(ctx, w0, w1)
	v, _ := NewVerifier(ctx, w0, L)
	pA, _ := p.PA()
	pB, cB, _ := v.Respond(pA)
	cA, _, err := p.Finish(pB, cB)
	if err != nil {
		t.Fatal(err)
	}
	if ke, err := v.Finish(flip(cA, 0)); !errors.Is(err, ErrAuth) || ke != nil {
		t.Errorf("wrong cA: %x, %v", ke, err)
	}
	if _, err := v.Finish(cA); !errors.Is(err, ErrInvalid) {
		t.Errorf("second Finish after a failure: err = %v", err)
	}

	// a prover that gets a wrong cB sends no cA
	p, _ = NewProver(ctx, w0, w1)
	v, _ = NewVerifier(ctx, w0, L)
	pA, _ = p.PA()
	pB, cB, _ = v.Respond(pA)
	if cA, ke, err := p.Finish(pB, flip(cB, 31)); !errors.Is(err, ErrAuth) || cA != nil || ke != nil {
		t.Errorf("wrong cB: %x, %x, %v", cA, ke, err)
	}

	identity := make([]byte, PublicKeySize)
	identity[0] = 4
	bad := map[string][]byte{
		"identity":   identity,
		"off curve":  flip(pA, 64),
		"compressed": hx(spakeMHex),
		"empty":      nil,
		"x too big":  append([]byte{4}, bytes.Repeat([]byte{0xff}, 64)...),
	}
	for name, pt := range bad {
		v, _ := NewVerifier(ctx, w0, L)
		if _, _, err := v.Respond(pt); !errors.Is(err, ErrInvalid) {
			t.Errorf("pA %s: err = %v", name, err)
		}
		p, _ := NewProver(ctx, w0, w1)
		if _, err := p.PA(); err != nil {
			t.Fatal(err)
		}
		if _, _, err := p.Finish(pt, cB); !errors.Is(err, ErrInvalid) {
			t.Errorf("pB %s: err = %v", name, err)
		}
		if _, err := NewVerifier(ctx, w0, pt); !errors.Is(err, ErrInvalid) {
			t.Errorf("L %s: err = %v", name, err)
		}
	}

	// order of calls
	p, _ = NewProver(ctx, w0, w1)
	if _, _, err := p.Finish(pB, cB); !errors.Is(err, ErrInvalid) {
		t.Errorf("Finish before PA: err = %v", err)
	}
	if _, err := p.PA(); err != nil {
		t.Fatal(err)
	}
	if _, err := p.PA(); !errors.Is(err, ErrInvalid) {
		t.Errorf("second PA: err = %v", err)
	}
	v, _ = NewVerifier(ctx, w0, L)
	if _, err := v.Finish(cA); !errors.Is(err, ErrInvalid) {
		t.Errorf("Finish before Respond: err = %v", err)
	}
	if _, _, err := v.Respond(pA); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.Respond(pA); !errors.Is(err, ErrInvalid) {
		t.Errorf("second Respond: err = %v", err)
	}

	// parameter set of spec 3.9
	for name, c := range map[string]struct {
		salt []byte
		iter int
	}{
		"iterations 999":    {salt, 999},
		"iterations 100001": {salt, 100001},
		"salt 15":           {salt[:15], 1000},
		"salt 33":           {make([]byte, 33), 1000},
	} {
		if _, _, err := PAKEValues(1, c.salt, c.iter); !errors.Is(err, ErrInvalid) {
			t.Errorf("PAKEValues %s: err = %v", name, err)
		}
	}
	if _, err := NewProver(ctx, w0[:31], w1); !errors.Is(err, ErrInvalid) {
		t.Errorf("short w0: err = %v", err)
	}
}

// Spec 3.10.3: Context = Hash("CHIP PAKE V1 Commissioning" || request || response).
func TestPAKEContext(t *testing.T) {
	want := Hash(append([]byte("CHIP PAKE V1 Commissioning"), "ab"...))
	if got := PAKEContext([]byte("a"), []byte("b")); !bytes.Equal(got, want[:]) {
		t.Errorf("PAKEContext = %x", got)
	}
	// the prefix of the spec, byte for byte
	prefix := []byte{0x43, 0x48, 0x49, 0x50, 0x20, 0x50, 0x41, 0x4b, 0x45, 0x20, 0x56, 0x31, 0x20, 0x43,
		0x6f, 0x6d, 0x6d, 0x69, 0x73, 0x73, 0x69, 0x6f, 0x6e, 0x69, 0x6e, 0x67}
	if string(prefix) != pakeContextPrefix {
		t.Errorf("prefix %q", pakeContextPrefix)
	}
}

// The public API has no randomness parameter: a test reader in production would make x, y
// or d predictable and w0 (and so the passcode) recoverable.
var (
	_ func(*Prover) ([]byte, error)                   = (*Prover).PA
	_ func(*Verifier, []byte) ([]byte, []byte, error) = (*Verifier).Respond
	_ func() (*PrivateKey, error)                     = GenerateKey
	_ func(*PrivateKey, []byte) ([]byte, error)       = (*PrivateKey).Sign
	_ func(int) ([]byte, error)                       = DRBG
)

// Review #3: a failed step ends the exchange, so one object answers at most one passcode guess.
func TestPASEOneShotAfterError(t *testing.T) {
	salt := []byte("SPAKE2P Key Salt")
	w0, w1, _ := PAKEValues(20202021, salt, 1000)
	_, L, _ := PAKEVerifier(20202021, salt, 1000)
	ctx := PAKEContext(nil, nil)
	p, _ := NewProver(ctx, w0, w1)
	pA, err := p.PA()
	if err != nil {
		t.Fatal(err)
	}

	v, _ := NewVerifier(ctx, w0, L)
	if _, _, err := v.Respond(flip(pA, 64)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad pA: err = %v", err)
	}
	if _, _, err := v.Respond(pA); !errors.Is(err, ErrInvalid) {
		t.Errorf("Respond after a failed Respond: err = %v", err)
	}

	p, _ = NewProver(ctx, w0, w1)
	if _, err := p.pa(bytes.NewReader(nil)); err == nil {
		t.Fatal("pa with an empty reader succeeded")
	}
	if _, err := p.PA(); !errors.Is(err, ErrInvalid) {
		t.Errorf("PA after a failed PA: err = %v", err)
	}
}

// Review #5: no secret stays in a Prover or Verifier once the exchange is over.
func TestPASEWipe(t *testing.T) {
	salt := []byte("SPAKE2P Key Salt")
	w0, w1, _ := PAKEValues(20202021, salt, 1000)
	_, L, _ := PAKEVerifier(20202021, salt, 1000)
	ctx := PAKEContext(nil, nil)
	zero := func(name string, bs ...[]byte) {
		t.Helper()
		for i, b := range bs {
			if len(b) == 0 || !bytes.Equal(b, make([]byte, len(b))) {
				t.Errorf("%s: secret %d not wiped: %x", name, i, b)
			}
		}
	}
	proverSecrets := func(p *Prover) [][]byte {
		return [][]byte{p.x, p.w0, p.w1, p.z, p.v, p.keys.ka, p.keys.ke, p.keys.kcA, p.keys.kcB}
	}
	verifierSecrets := func(v *Verifier) [][]byte {
		return [][]byte{v.w0, v.z, v.v, v.expectedCA, v.keys.ka, v.keys.ke, v.keys.kcA, v.keys.kcB}
	}

	// success
	p, _ := NewProver(ctx, w0, w1)
	v, _ := NewVerifier(ctx, w0, L)
	pA, _ := p.PA()
	pB, cB, _ := v.Respond(pA)
	cA, keP, err := p.Finish(pB, cB)
	if err != nil {
		t.Fatal(err)
	}
	keV, err := v.Finish(cA)
	if err != nil || !bytes.Equal(keP, keV) || bytes.Equal(keP, make([]byte, 16)) {
		t.Fatalf("keys %x %x, %v", keP, keV, err)
	}
	zero("prover after Finish", proverSecrets(p)...)
	zero("verifier after Finish", verifierSecrets(v)...)

	// wrong confirmations
	p, _ = NewProver(ctx, w0, w1)
	v, _ = NewVerifier(ctx, w0, L)
	pA, _ = p.PA()
	pB, cB, _ = v.Respond(pA)
	if _, _, err := p.Finish(pB, flip(cB, 0)); !errors.Is(err, ErrAuth) {
		t.Fatal(err)
	}
	if _, err := v.Finish(flip(cA, 0)); !errors.Is(err, ErrAuth) {
		t.Fatal(err)
	}
	zero("prover after wrong cB", proverSecrets(p)...)
	zero("verifier after wrong cA", verifierSecrets(v)...)

	// a failed Respond wipes w0
	v, _ = NewVerifier(ctx, w0, L)
	if _, _, err := v.Respond(flip(pA, 64)); err == nil {
		t.Fatal("bad pA accepted")
	}
	zero("verifier after failed Respond", v.w0)
}

// Review #4: scalar reduces mod n without math/big, and agrees with math/big.
func TestScalarReduction(t *testing.T) {
	n := new(big.Int).SetBytes(p256Order)
	check := func(b []byte) {
		t.Helper()
		want := new(big.Int).Mod(new(big.Int).SetBytes(b), n).FillBytes(make([]byte, 32))
		if got := scalar(b); !bytes.Equal(got, want) {
			t.Fatalf("scalar(%x) = %x, want %x", b, got, want)
		}
	}
	nm1 := new(big.Int).Sub(n, big.NewInt(1)).Bytes()
	np1 := new(big.Int).Add(n, big.NewInt(1)).Bytes()
	for _, b := range [][]byte{nil, {0}, {1}, nm1, p256Order, np1, bytes.Repeat([]byte{0xff}, 32),
		bytes.Repeat([]byte{0xff}, 40), append(make([]byte, 8), p256Order...), append(p256Order, make([]byte, 8)...)} {
		check(b)
	}
	rng := mrand.New(mrand.NewPCG(1, 2))
	for range 20000 {
		b := make([]byte, rng.IntN(65))
		for i := range b {
			b[i] = byte(rng.Uint32())
		}
		check(b)
	}
	// math/big allocates; the constant-time version allocates only its result
	in := bytes.Repeat([]byte{0xab}, wSize)
	if a := testing.AllocsPerRun(100, func() { scalar(in) }); a != 1 {
		t.Errorf("scalar allocates %v times, want 1", a)
	}
}

func TestIsScalar(t *testing.T) {
	n := new(big.Int).SetBytes(p256Order)
	for _, c := range []struct {
		k  *big.Int
		ok bool
	}{{big.NewInt(0), false}, {big.NewInt(1), true}, {new(big.Int).Sub(n, big.NewInt(1)), true}, {n, false},
		{new(big.Int).Add(n, big.NewInt(1)), false}, {new(big.Int).Lsh(big.NewInt(1), 255), true},
		{new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1)), false}} {
		if got := isScalar(c.k.FillBytes(make([]byte, 32))); got != c.ok {
			t.Errorf("isScalar(%x) = %v", c.k, got)
		}
	}
}

// -M and -N are the negations of M and N.
func TestSpakeNegPoints(t *testing.T) {
	for name, c := range map[string][2]point{"M": {spakeM, spakeNegM}, "N": {spakeN, spakeNegN}} {
		if !c[0].add(c[1]).isIdentity() {
			t.Errorf("%s + -%s is not the identity", name, name)
		}
		if _, err := c[1].encode(); err != nil {
			t.Errorf("-%s: %v", name, err)
		}
	}
}

// Review #6: PASE refuses passcodes the spec forbids (5.1.1.6 range, 5.1.7.1 list).
func TestPAKEValuesPasscode(t *testing.T) {
	salt := []byte("SPAKE2P Key Salt")
	for _, p := range []uint32{0, 99999999, 100000000, 0xffffffff, 11111111, 22222222, 33333333, 44444444,
		55555555, 66666666, 77777777, 88888888, 12345678, 87654321} {
		if _, _, err := PAKEValues(p, salt, 1000); !errors.Is(err, ErrInvalid) {
			t.Errorf("PAKEValues(%d): err = %v", p, err)
		}
		if _, _, err := PAKEVerifier(p, salt, 1000); !errors.Is(err, ErrInvalid) {
			t.Errorf("PAKEVerifier(%d): err = %v", p, err)
		}
	}
	for _, p := range []uint32{1, 5, 20202021, 99999998, 11111112} {
		if _, _, err := PAKEValues(p, salt, 1000); err != nil {
			t.Errorf("PAKEValues(%d): %v", p, err)
		}
	}
}

// The transcript holds w0, Z and V; spakeSchedule clears it, and it never regrows.
func TestSpakeTranscriptWiped(t *testing.T) {
	f := bytes.Repeat([]byte{1}, 65)
	tt := spakeTranscript(f, f, f, f, f, f, f, f)
	if len(tt) != cap(tt) {
		t.Errorf("transcript len %d cap %d: not allocated at exact size", len(tt), cap(tt))
	}
	if _, err := spakeSchedule(tt); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(tt, make([]byte, len(tt))) {
		t.Error("transcript not wiped")
	}
}

// Wipe after the first round (an abandoned exchange) zeroes the secrets
// already held, and the object refuses to continue.
func TestPASEWipeMidway(t *testing.T) {
	salt := []byte("SPAKE2P Key Salt")
	w0, w1, _ := PAKEValues(20202021, salt, 1000)
	_, L, _ := PAKEVerifier(20202021, salt, 1000)
	ctx := PAKEContext(nil, nil)
	p, _ := NewProver(ctx, w0, w1)
	v, _ := NewVerifier(ctx, w0, L)
	pA, _ := p.PA()
	pB, cB, err := v.Respond(pA)
	if err != nil {
		t.Fatal(err)
	}
	p.Wipe()
	v.Wipe()
	for i, b := range [][]byte{p.x, p.w0, p.w1, v.w0, v.z, v.v, v.expectedCA, v.keys.ka, v.keys.ke, v.keys.kcA, v.keys.kcB} {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Errorf("secret %d not wiped: %x", i, b)
		}
	}
	if _, _, err := p.Finish(pB, cB); err == nil {
		t.Fatal("wiped prover finished")
	}
	if _, err := v.Finish(make([]byte, 32)); err == nil {
		t.Fatal("wiped verifier finished")
	}
}
