package securechannel

import (
	"bytes"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/storage"
)

func FuzzDecodeStatusReport(f *testing.F) {
	for _, s := range []string{"0100020000005200", "0000bbaaf1ff0000", "0100bbaaf1ffc1265566eeff", "080000000000" + "0400" + "f401", "0800000000000400f4"} {
		f.Add(unhex(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := DecodeStatusReport(b)
		if err != nil {
			return
		}
		if !bytes.Equal(s.Append(nil), b) {
			t.Fatalf("re-encoding %x gives %x", b, s.Append(nil))
		}
	})
}

// FuzzDecodePASE runs every PASE decoder on the input; whatever decodes must
// re-encode to something that decodes to the same message.
func FuzzDecodePASE(f *testing.F) {
	req, _ := (&PBKDFParamRequest{InitiatorRandom: make([]byte, 32), InitiatorSessionID: 1, SessionParams: dm.Some(DefaultSessionParameters())}).Encode()
	resp, _ := (&PBKDFParamResponse{InitiatorRandom: make([]byte, 32), ResponderRandom: make([]byte, 32), ResponderSessionID: 2,
		PBKDFParameters: dm.Some(PBKDFParameters{Iterations: 1000, Salt: testSalt}), SessionParams: dm.Some(DefaultSessionParameters())}).Encode()
	p1, _ := (&Pake1{PA: make([]byte, 65)}).Encode()
	p2, _ := (&Pake2{PB: make([]byte, 65), CB: make([]byte, 32)}).Encode()
	sp, _ := EncodeSessionParameters(DefaultSessionParameters())
	for _, b := range [][]byte{req, resp, p1, p2, sp, {0x15, 0x18}} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		// Encoding may add SESSION_ACTIVE_INTERVAL (4.13.1), so compare from the first re-encoding on.
		if m, err := DecodePBKDFParamRequest(b); err == nil {
			e1, err1 := m.Encode()
			m2, err2 := DecodePBKDFParamRequest(e1)
			e2, err3 := m2.Encode()
			if err1 != nil || err2 != nil || err3 != nil || !bytes.Equal(e1, e2) || m2.InitiatorSessionID != m.InitiatorSessionID {
				t.Fatalf("request round trip: %v %v %v", err1, err2, err3)
			}
		}
		if m, err := DecodePBKDFParamResponse(b); err == nil {
			e1, err1 := m.Encode()
			m2, err2 := DecodePBKDFParamResponse(e1)
			e2, err3 := m2.Encode()
			if err1 != nil || err2 != nil || err3 != nil || !bytes.Equal(e1, e2) || m2.ResponderSessionID != m.ResponderSessionID {
				t.Fatalf("response round trip: %v %v %v", err1, err2, err3)
			}
		}
		if m, err := DecodePake1(b); err == nil && len(m.PA) != 65 {
			t.Fatal("pA length")
		}
		if m, err := DecodePake2(b); err == nil && (len(m.PB) != 65 || len(m.CB) != 32) {
			t.Fatal("Pake2 lengths")
		}
		if m, err := DecodePake3(b); err == nil && len(m.CA) != 32 {
			t.Fatal("cA length")
		}
		if p, err := DecodeSessionParameters(b); err == nil {
			e, err := EncodeSessionParameters(p)
			if p2, err2 := DecodeSessionParameters(e); err != nil || err2 != nil || p2.MRP() != p.MRP() {
				t.Fatalf("parameters round trip: %v %v", err, err2)
			}
		}
	})
}

// FuzzResponder sends a well-formed PBKDFParamRequest and then two arbitrary
// messages (opcode and payload) on the same exchange: no panic, no session,
// and once the timeout passed no attempt open. Each message can start at most
// one attempt (after a failure the exchange is gone), so 1..3 failures.
func FuzzResponder(f *testing.F) {
	p1, _ := (&Pake1{PA: make([]byte, 65)}).Encode()
	p3, _ := (&Pake3{CA: make([]byte, 32)}).Encode()
	f.Add(uint8(OpPake1), p1, uint8(OpPake3), p3)
	f.Add(uint8(OpStatusReport), unhex("0100000000000200"), uint8(0), []byte{})
	f.Add(uint8(OpPake3), p3, uint8(OpPake1), p1)
	f.Fuzz(func(t *testing.T, op1 uint8, b1 []byte, op2 uint8, b2 []byte) {
		w := newWorld(t)
		r, dev, fails := w.device(ResponderConfig{})
		req, _ := (&PBKDFParamRequest{InitiatorRandom: make([]byte, 32), InitiatorSessionID: 9}).Encode()
		rec := w.rawInitiator(OpPBKDFParamRequest, req)
		w.run(time.Second)
		for _, m := range []struct {
			op uint8
			b  []byte
		}{{op1, b1}, {op2, b2}} {
			if rec.ex.Send(message.ProtocolSecureChannel, m.op, m.b, 0) != nil {
				return // too large for the transport
			}
			w.run(time.Second)
		}
		w.clk.Advance(DefaultResponderTimeout)
		if len(*fails) < 1 || len(*fails) > 3 || dev.n != 0 || r.attempt != nil {
			t.Fatalf("failures %v, established %d", *fails, dev.n)
		}
	})
}

// FuzzDecodeCASE runs every CASE decoder and the resumption record decoders on the input;
// whatever decodes re-encodes to bytes that decode to the same fields.
func FuzzDecodeCASE(f *testing.F) {
	key, _ := mcrypto.GenerateKey()
	s1, _ := (&Sigma1{InitiatorRandom: make([]byte, 32), InitiatorSessionID: 1, DestinationID: make([]byte, 32),
		InitiatorEphPubKey: key.PublicKey(), SessionParams: dm.Some(DefaultSessionParameters()),
		ResumptionID: make([]byte, 16), InitiatorResumeMIC: make([]byte, 16)}).Encode()
	s2, _ := (&Sigma2{ResponderRandom: make([]byte, 32), ResponderSessionID: 2, ResponderEphPubKey: key.PublicKey(),
		Encrypted2: make([]byte, 40), SessionParams: dm.Some(DefaultSessionParameters())}).Encode()
	s2r, _ := (&Sigma2Resume{ResumptionID: make([]byte, 16), Sigma2ResumeMIC: make([]byte, 16), ResponderSessionID: 3}).Encode()
	s3, _ := (&Sigma3{Encrypted3: make([]byte, 40)}).Encode()
	tbe, _ := (&TBEData{NOC: make([]byte, 10), ICAC: make([]byte, 10), Signature: make([]byte, 64), ResumptionID: make([]byte, 16)}).Encode()
	for _, b := range [][]byte{s1, s2, s2r, s3, tbe, {0x15, 0x18}} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if m, err := DecodeSigma1(b); err == nil {
			e, err := m.Encode()
			m2, err2 := DecodeSigma1(e)
			if err != nil || err2 != nil || !bytes.Equal(m2.InitiatorRandom, m.InitiatorRandom) || m2.Resumption() != m.Resumption() ||
				!bytes.Equal(m2.DestinationID, m.DestinationID) || m2.InitiatorSessionID != m.InitiatorSessionID {
				t.Fatalf("Sigma1 round trip: %v %v", err, err2)
			}
		}
		if m, err := DecodeSigma2(b); err == nil {
			e, err := m.Encode()
			m2, err2 := DecodeSigma2(e)
			if err != nil || err2 != nil || !bytes.Equal(m2.Encrypted2, m.Encrypted2) || m2.ResponderSessionID != m.ResponderSessionID {
				t.Fatalf("Sigma2 round trip: %v %v", err, err2)
			}
		}
		if m, err := DecodeSigma2Resume(b); err == nil {
			e, err := m.Encode()
			m2, err2 := DecodeSigma2Resume(e)
			if err != nil || err2 != nil || !bytes.Equal(m2.Sigma2ResumeMIC, m.Sigma2ResumeMIC) || m2.ResponderSessionID != m.ResponderSessionID {
				t.Fatalf("Sigma2_Resume round trip: %v %v", err, err2)
			}
		}
		if m, err := DecodeSigma3(b); err == nil {
			e, err := m.Encode()
			if m2, err2 := DecodeSigma3(e); err != nil || err2 != nil || !bytes.Equal(m2.Encrypted3, m.Encrypted3) {
				t.Fatalf("Sigma3 round trip: %v %v", err, err2)
			}
		}
		for _, sigma2 := range []bool{true, false} {
			if m, err := decodeTBE(b, sigma2); err == nil {
				e, err := m.Encode()
				m2, err2 := decodeTBE(e, sigma2)
				if err != nil || err2 != nil || !bytes.Equal(m2.NOC, m.NOC) || !bytes.Equal(m2.ICAC, m.ICAC) ||
					!bytes.Equal(m2.Signature, m.Signature) || !bytes.Equal(m2.ResumptionID, m.ResumptionID) {
					t.Fatalf("TBEData round trip: %v %v", err, err2)
				}
			}
		}
		mem := storage.NewMemory()
		s := NewStoreResumption(mem, 0)
		_ = mem.Set(stateKey(peerKey{1, 2}), b)
		_ = mem.Set(keyResumptionIndex, b)
		_ = mem.Set(linkKey(make([]byte, 16)), b)
		if r, err := s.FindByPeer(1, 2); err == nil && (len(r.ResumptionID) != 16 || len(r.PeerCATs) > 3) {
			t.Fatal("bad record loaded")
		}
		_, _ = s.FindByID(make([]byte, 16))
		_, _ = s.loadIndex()
	})
}

// FuzzCASEResponder sends a Sigma1 that matches the device's fabric and then two arbitrary
// messages on the same exchange: no panic, no session, no attempt left after the timeout.
func FuzzCASEResponder(f *testing.F) {
	s3, _ := (&Sigma3{Encrypted3: make([]byte, 40)}).Encode()
	f.Add(uint8(OpSigma3), s3, uint8(OpStatusReport), unhex("0000000000000000"))
	f.Add(uint8(OpStatusReport), unhex("0100000000000200"), uint8(0), []byte{})
	f.Add(uint8(OpSigma1), []byte{0x15, 0x18}, uint8(OpSigma3), s3)
	ctrl := chipTable(f, "Node01_02")
	f.Fuzz(func(t *testing.T, op1 uint8, b1 []byte, op2 uint8, b2 []byte) {
		w := &caseWorld{world: newWorld(t), ctrlFabrics: ctrl, devFabrics: chipTable(t, "Node01_01")}
		r, dev, _ := w.responder(CASEResponderConfig{Resumption: NewMemoryResumption(0)})
		rec := w.rawInitiator(OpSigma1, sigma1For(t, ctrl.Get(1), node01_01, dm.Some(DefaultSessionParameters())))
		w.run(time.Second)
		for _, m := range []struct {
			op uint8
			b  []byte
		}{{op1, b1}, {op2, b2}} {
			if rec.ex.Send(message.ProtocolSecureChannel, m.op, m.b, 0) != nil {
				return
			}
			w.run(time.Second)
		}
		w.clk.Advance(DefaultCASEResponderTimeout)
		w.run(time.Minute)
		if dev.n != 0 || r.attempt != nil {
			t.Fatalf("established %d, attempt left %v", dev.n, r.attempt != nil)
		}
	})
}
