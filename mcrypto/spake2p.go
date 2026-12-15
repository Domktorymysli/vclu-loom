package mcrypto

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"io"
)

// SPAKE2+ for PASE (spec 3.10): P-256, SHA-256, HKDF-SHA256, HMAC-SHA256, no
// identities. The prover is the commissioner, the verifier the commissionee.

// M and N, compressed, as listed in spec 3.10.
const (
	spakeMHex = "02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f"
	spakeNHex = "03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49"
)

// wSize is CRYPTO_W_SIZE_BYTES.
const wSize = GroupSize + 8

var spakeM, spakeN = mustPoint(spakeMHex), mustPoint(spakeNHex)

// -M and -N, so Y - w0*N is Y + w0*(-N) with no secret-dependent negation.
var spakeNegM, spakeNegN = spakeM.neg(), spakeN.neg()

func mustPoint(s string) point {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	p, err := decodeCompressed(b)
	if err != nil {
		panic(err)
	}
	return p
}

// pakeContextPrefix is ContextPrefixValue of spec 3.10.3.
const pakeContextPrefix = "CHIP PAKE V1 Commissioning"

// PAKEContext is the Context of spec 3.10.3: Hash(prefix || PBKDFParamRequest ||
// PBKDFParamResponse). Pass nil for both when the messages were not exchanged.
func PAKEContext(pbkdfParamRequest, pbkdfParamResponse []byte) []byte {
	h := sha256.New()
	h.Write([]byte(pakeContextPrefix))
	h.Write(pbkdfParamRequest)
	h.Write(pbkdfParamResponse)
	return h.Sum(nil)
}

// Passcode limits (spec 5.1.1.6).
const (
	MinPasscode = 1
	MaxPasscode = 99999998
)

// ValidPasscode reports whether p is in range and not one of the invalid passcodes
// (spec 5.1.1.6, 5.1.7.1). The onboarding package uses this rule too.
func ValidPasscode(p uint32) bool {
	if p < MinPasscode || p > MaxPasscode {
		return false
	}
	switch p {
	case 11111111, 22222222, 33333333, 44444444, 55555555, 66666666, 77777777, 88888888, 12345678, 87654321:
		return false
	}
	return true
}

// PAKEValues is Crypto_PAKEValues_Initiator (spec 3.10): w0 and w1 from the passcode.
func PAKEValues(passcode uint32, salt []byte, iterations int) (w0, w1 []byte, err error) {
	if !ValidPasscode(passcode) || iterations < PBKDFIterationsMin || iterations > PBKDFIterationsMax {
		return nil, nil, ErrInvalid
	}
	var pc [4]byte
	binary.LittleEndian.PutUint32(pc[:], passcode)
	ws, err := PBKDF(pc[:], salt, iterations, 2*wSize)
	if err != nil {
		return nil, nil, err
	}
	return scalar(ws[:wSize]), scalar(ws[wSize:]), nil
}

// PAKEVerifier is Crypto_PAKEValues_Responder (spec 3.10): w0 and L = w1*P. The
// commissionee stores these two and never w1.
func PAKEVerifier(passcode uint32, salt []byte, iterations int) (w0, L []byte, err error) {
	w0, w1, err := PAKEValues(passcode, salt, iterations)
	if err != nil {
		return nil, nil, err
	}
	L, err = ComputeL(w1)
	clear(w1)
	return w0, L, err
}

// ComputeL returns L = w1*P for a 32-byte w1.
func ComputeL(w1 []byte) ([]byte, error) {
	if len(w1) != GroupSize {
		return nil, ErrInvalid
	}
	return baseMul(scalar(w1)).encode()
}

// spakeKeys is the key schedule of SPAKE2+ draft-01: Ka || Ke = Hash(TT),
// KcA || KcB = KDF(Ka, nil, "ConfirmationKeys").
type spakeKeys struct {
	ka, ke, kcA, kcB []byte
}

func spakeTranscript(context, idProver, idVerifier, pA, pB, z, v, w0 []byte) []byte {
	m, _ := spakeM.encode()
	n, _ := spakeN.encode()
	fields := [][]byte{context, idProver, idVerifier, m, n, pA, pB, z, v, w0}
	size := 0
	for _, f := range fields {
		size += 8 + len(f)
	}
	tt := make([]byte, 0, size) // exact size: no stale copies of w0, Z, V from growing
	for _, f := range fields {
		tt = binary.LittleEndian.AppendUint64(tt, uint64(len(f)))
		tt = append(tt, f...)
	}
	return tt
}

// spakeSchedule clears tt and its own copy of Ka || Ke.
func spakeSchedule(tt []byte) (spakeKeys, error) {
	h := sha256.Sum256(tt)
	clear(tt)
	defer clear(h[:])
	kc, err := KDF(h[:HashSize/2], nil, []byte("ConfirmationKeys"), HashSize)
	if err != nil {
		return spakeKeys{}, err
	}
	return spakeKeys{
		ka:  append([]byte(nil), h[:HashSize/2]...),
		ke:  append([]byte(nil), h[HashSize/2:]...),
		kcA: kc[:HashSize/2],
		kcB: kc[HashSize/2:],
	}, nil
}

// Prover is the commissioner side of PASE: PA, then Finish.
type Prover struct {
	context, idProver, idVerifier []byte
	w0, w1                        []byte
	x, pA                         []byte
	z, v                          []byte
	keys                          spakeKeys
	done                          bool
	trace                         func(z, v []byte, k spakeKeys) // tests only
}

// NewProver starts SPAKE2+ with the Context of PAKEContext and the 32-byte w0 and w1 of PAKEValues.
func NewProver(context, w0, w1 []byte) (*Prover, error) {
	return newProver(context, nil, nil, w0, w1)
}

func newProver(context, idProver, idVerifier, w0, w1 []byte) (*Prover, error) {
	if len(w0) != GroupSize || len(w1) != GroupSize {
		return nil, ErrInvalid
	}
	return &Prover{context: context, idProver: idProver, idVerifier: idVerifier, w0: scalar(w0), w1: scalar(w1)}, nil
}

// PA is Crypto_pA (spec 3.10.1): X = x*P + w0*M with x from crypto/rand.
func (p *Prover) PA() ([]byte, error) { return p.pa(rand.Reader) }

// pa takes x from r; only the vector tests pass a reader other than crypto/rand.
func (p *Prover) pa(r io.Reader) (_ []byte, err error) {
	if p.pA != nil || p.done {
		return nil, ErrInvalid
	}
	defer func() {
		if err != nil {
			p.done = true
			p.wipe()
		}
	}()
	x, err := randomScalar(r)
	if err != nil {
		return nil, err
	}
	pA, err := baseMul(x).add(spakeM.mul(p.w0)).encode()
	if err != nil {
		return nil, err
	}
	p.x, p.pA = x, pA
	return pA, nil
}

// Finish takes pB and cB from Pake2, checks cB and returns cA for Pake3 and the
// session key Ke (spec 3.10.4). Any error ends the exchange.
func (p *Prover) Finish(pB, cB []byte) (cA, ke []byte, err error) {
	if p.pA == nil || p.done {
		return nil, nil, ErrInvalid
	}
	p.done = true
	defer p.wipe()
	y, err := decodePoint(pB)
	if err != nil {
		return nil, nil, err
	}
	t := y.add(spakeNegN.mul(p.w0)) // Y - w0*N
	z, err := t.mul(p.x).encode()
	if err != nil {
		return nil, nil, err
	}
	v, err := t.mul(p.w1).encode()
	if err != nil {
		return nil, nil, err
	}
	p.z, p.v = z, v
	p.keys, err = spakeSchedule(spakeTranscript(p.context, p.idProver, p.idVerifier, p.pA, pB, z, v, p.w0))
	if err != nil {
		return nil, nil, err
	}
	if p.trace != nil {
		p.trace(z, v, p.keys)
	}
	if !hmacEqual(HMAC(p.keys.kcB, p.pA), cB) {
		return nil, nil, ErrAuth
	}
	return HMAC(p.keys.kcA, pB), bytes.Clone(p.keys.ke), nil
}

// wipe clears every secret once the exchange is over, successful or not.
// Wipe zeroes the prover's secrets and ends it, for an exchange abandoned midway.
func (p *Prover) Wipe() {
	p.done = true
	p.wipe()
}

func (p *Prover) wipe() {
	for _, b := range [][]byte{p.x, p.w0, p.w1, p.z, p.v} {
		clear(b)
	}
	p.keys.wipe()
}

func (k spakeKeys) wipe() {
	for _, b := range [][]byte{k.ka, k.ke, k.kcA, k.kcB} {
		clear(b)
	}
}

// Verifier is the commissionee side of PASE: Respond, then Finish.
type Verifier struct {
	context, idProver, idVerifier []byte
	w0                            []byte
	l                             point
	pB                            []byte
	z, v                          []byte
	keys                          spakeKeys
	expectedCA                    []byte
	done                          bool
	trace                         func(z, v []byte, k spakeKeys) // tests only
}

// NewVerifier starts SPAKE2+ with the Context of PAKEContext and the stored w0 and L of PAKEVerifier.
func NewVerifier(context, w0, L []byte) (*Verifier, error) {
	return newVerifier(context, nil, nil, w0, L)
}

func newVerifier(context, idProver, idVerifier, w0, L []byte) (*Verifier, error) {
	if len(w0) != GroupSize {
		return nil, ErrInvalid
	}
	l, err := decodePoint(L)
	if err != nil {
		return nil, err
	}
	return &Verifier{context: context, idProver: idProver, idVerifier: idVerifier, w0: scalar(w0), l: l}, nil
}

// Respond takes pA from Pake1 and returns pB = y*P + w0*N (spec 3.10.2) and cB for
// Pake2, with y from crypto/rand.
func (v *Verifier) Respond(pA []byte) (pB, cB []byte, err error) { return v.respond(rand.Reader, pA) }

// respond takes y from r; only the vector tests pass a reader other than crypto/rand.
//
// The object is single-use: after any error it refuses further calls, because each
// Respond with a chosen pA answers one passcode guess. The PASE layer counts a failed
// Respond as a failed commissioning attempt (spec 5.5).
func (v *Verifier) respond(r io.Reader, pA []byte) (pB, cB []byte, err error) {
	if v.pB != nil || v.done {
		return nil, nil, ErrInvalid
	}
	defer func() {
		if err != nil {
			v.done = true
			v.wipe()
		}
	}()
	x, err := decodePoint(pA)
	if err != nil {
		return nil, nil, err
	}
	y, err := randomScalar(r)
	if err != nil {
		return nil, nil, err
	}
	defer clear(y)
	pB, err = baseMul(y).add(spakeN.mul(v.w0)).encode()
	if err != nil {
		return nil, nil, err
	}
	t := x.add(spakeNegM.mul(v.w0)) // X - w0*M
	z, err := t.mul(y).encode()
	if err != nil {
		return nil, nil, err
	}
	vv, err := v.l.mul(y).encode()
	if err != nil {
		return nil, nil, err
	}
	keys, err := spakeSchedule(spakeTranscript(v.context, v.idProver, v.idVerifier, pA, pB, z, vv, v.w0))
	if err != nil {
		return nil, nil, err
	}
	v.pB, v.z, v.v, v.keys = pB, z, vv, keys
	if v.trace != nil {
		v.trace(z, vv, keys)
	}
	v.expectedCA = HMAC(keys.kcA, pB)
	return pB, HMAC(keys.kcB, pA), nil
}

// Finish checks cA from Pake3 and returns the session key Ke.
func (v *Verifier) Finish(cA []byte) (ke []byte, err error) {
	if v.pB == nil || v.done {
		return nil, ErrInvalid
	}
	v.done = true
	defer v.wipe()
	if !hmacEqual(v.expectedCA, cA) {
		return nil, ErrAuth
	}
	return bytes.Clone(v.keys.ke), nil
}

// wipe clears every secret once the exchange is over, successful or not.
// Wipe zeroes the verifier's secrets and ends it, for an exchange abandoned midway.
func (v *Verifier) Wipe() {
	v.done = true
	v.wipe()
}

func (v *Verifier) wipe() {
	for _, b := range [][]byte{v.w0, v.z, v.v, v.expectedCA} {
		clear(b)
	}
	v.keys.wipe()
}

func hmacEqual(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }
