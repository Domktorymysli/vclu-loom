package securechannel

// CASE test harness: CHIP's credential sets (TestCASESession.cpp:466-547) in fabric tables, a
// responder on the device and an initiator on the commissioner, on the PASE harness world.

import (
	"sync"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/cert"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/fabric"
	"github.com/Domktorymysli/vclu-loom/internal/chipvec"
	"github.com/Domktorymysli/vclu-loom/internal/testca"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/storage"
)

var (
	vecOnce sync.Once
	vecs    chipvec.Set
	vecErr  error
)

// vec returns an array from CHIPCert_test_vectors.cpp (commit 3e201930b301).
func vec(t testing.TB, name string) []byte {
	t.Helper()
	vecOnce.Do(func() {
		vecs, vecErr = chipvec.Load("../third_party/connectedhomeip", "credentials-tests/CHIPCert_test_vectors.cpp")
	})
	if vecErr != nil {
		t.Fatal(vecErr)
	}
	v, err := vecs.Get(name)
	if err != nil {
		t.Fatal(err)
	}
	return v.Data
}

// CHIP's identities: the device is Node01_01 (TestCASESession.cpp:436), the commissioner Node01_02 (:437).
const (
	node01_01 = 0xDEDEDEDE00010001
	node01_02 = 0xDEDEDEDE00010002
	fabric1D  = 0xFAB000000000001D
)

// caseBuild is the firmware build time of both test nodes: their Last Known Good Time.
var caseBuild = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// chipTable holds one CHIP test identity with InitTestIpk's single all-zero epoch key (:442).
func chipTable(t testing.TB, node string) *fabric.Table {
	t.Helper()
	tb, err := fabric.New(fabric.Config{Store: storage.NewMemory(), BuildTime: caseBuild})
	if err != nil {
		t.Fatal(err)
	}
	key, err := mcrypto.NewPrivateKey(vec(t, "sTestCert_"+node+"_PrivateKey"))
	if err != nil {
		t.Fatal(err)
	}
	n := fabric.NewFabric{Key: key, VendorID: 0xFFF1, NOC: vec(t, "sTestCert_"+node+"_Chip"), IPK: make([]byte, 16),
		RCAC: vec(t, "sTestCert_Root01_Chip")}
	if node == "Node01_01" {
		n.ICAC = vec(t, "sTestCert_ICA01_Chip")
	}
	if _, err := tb.Add(n); err != nil {
		t.Fatal(err)
	}
	return tb
}

// caseWorld is the PASE world with fabrics: ctrl is Node01_02, dev Node01_01, one shared fabric.
type caseWorld struct {
	*world
	ctrlFabrics, devFabrics *fabric.Table
}

func newCASEWorld(t *testing.T) *caseWorld {
	return &caseWorld{world: newWorld(t), ctrlFabrics: chipTable(t, "Node01_02"), devFabrics: chipTable(t, "Node01_01")}
}

// responder starts a CASE responder on the device.
func (w *caseWorld) responder(cfg CASEResponderConfig) (*CASEResponder, *result, *[]error) {
	res, fails := &result{}, &[]error{}
	cfg.Sessions, cfg.Dispatcher, cfg.Clock = w.dev.sm, w.dev.disp, w.clk
	if cfg.Fabrics == nil {
		cfg.Fabrics = w.devFabrics
	}
	if cfg.Params == (SessionParameters{}) {
		cfg.Params = DefaultSessionParameters()
	}
	cfg.OnEstablished = func(e Established) { res.done(e, nil) }
	cfg.OnFailure = func(err error) { *fails = append(*fails, err) }
	r, err := NewCASEResponder(cfg)
	if err != nil {
		w.t.Fatal(err)
	}
	return r, res, fails
}

// initiate starts CASE from the commissioner to Node01_01 on fabric index 1.
func (w *caseWorld) initiate(cfg CASEInitiatorConfig) (*CASEInitiator, *result, error) {
	res := &result{}
	cfg.Sessions, cfg.Exchanges, cfg.Clock, cfg.Peer = w.ctrl.sm, w.ctrl.ex, w.clk, w.dev.addr
	if cfg.Fabrics == nil {
		cfg.Fabrics = w.ctrlFabrics
	}
	if cfg.FabricIndex == 0 {
		cfg.FabricIndex = 1
	}
	if cfg.PeerNodeID == 0 {
		cfg.PeerNodeID = node01_01
	}
	if cfg.Params == (SessionParameters{}) {
		cfg.Params = DefaultSessionParameters()
	}
	cfg.Done = res.done
	i, err := EstablishCASE(cfg)
	return i, res, err
}

// sigma1For builds a Sigma1 a commissioner on f would send to peer, with fresh random and key.
func sigma1For(t testing.TB, f *fabric.Fabric, peer uint64, params dm.Optional[SessionParameters]) []byte {
	t.Helper()
	ipk, err := f.IPK()
	if err != nil {
		t.Fatal(err)
	}
	random, _ := mcrypto.DRBG(32)
	key, _ := mcrypto.GenerateKey()
	b, err := (&Sigma1{InitiatorRandom: random, InitiatorSessionID: 0x1234, SessionParams: params, InitiatorEphPubKey: key.PublicKey(),
		DestinationID: fabric.DestinationID(ipk, random, f.RootPublicKey(), f.FabricID(), peer)}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// statusFrom returns the status reports sent by n, in order.
func (w *world) statusFrom(n *node) []StatusReport {
	var out []StatusReport
	for _, s := range w.sniffed {
		if s.from == n.addr && !s.secure && s.ph.Opcode == OpStatusReport && s.ph.Protocol == message.ProtocolSecureChannel {
			if r, err := DecodeStatusReport(s.body); err == nil {
				out = append(out, r)
			}
		}
	}
	return out
}

// failFirstStatusReport is CHIP's FailTheFirstStatusReportSend (TestCASESession.cpp:69):
// the first unencrypted status report n sends fails at the transport.
func failFirstStatusReport(n *node) *bool {
	armed := true
	n.conn.fail = func(b []byte) error {
		h, hl, herr := message.DecodeHeader(b)
		if herr == nil && h.Unsecured() && armed {
			if ph, _, perr := message.DecodeProtocolHeader(b[hl:]); perr == nil && ph.Opcode == OpStatusReport {
				armed = false
				return errSendForTest
			}
		}
		return nil
	}
	return &armed
}

var errSendForTest = cert.ErrInvalid // any error; CHIP uses CHIP_ERROR_BAD_REQUEST

// countingStore wraps a ResumptionStore and counts saves (CHIP's SessionResumptionTestStorage mSaveCount).
type countingStore struct {
	ResumptionStore
	saves int
}

func (c *countingStore) Save(r ResumptionRecord) error { c.saves++; return c.ResumptionStore.Save(r) }

// issuedTable holds one identity issued by ca, with an all-zero IPK epoch key.
func issuedTable(t *testing.T, ca *testca.CA, fabricID, node uint64, build time.Time) (*fabric.Table, testca.Chain) {
	t.Helper()
	ch, err := ca.Issue(fabricID, node)
	if err != nil {
		t.Fatal(err)
	}
	tb, err := fabric.New(fabric.Config{Store: storage.NewMemory(), BuildTime: build})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tb.Add(fabric.NewFabric{RCAC: ch.RCAC, ICAC: ch.ICAC, NOC: ch.NOC, Key: ch.Key, IPK: make([]byte, 16)}); err != nil {
		t.Fatal(err)
	}
	return tb, ch
}

func newCA(t *testing.T, icac bool, notBefore, notAfter uint32) *testca.CA {
	t.Helper()
	ca, err := testca.New(0xCACACACA00000001, icac, 0, notBefore, notAfter)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}
