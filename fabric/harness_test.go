package fabric

import (
	"sync"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/cert"
	"github.com/Domktorymysli/vclu-loom/internal/chipvec"
	"github.com/Domktorymysli/vclu-loom/internal/testca"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/storage"
)

var (
	vecOnce sync.Once
	vecs    chipvec.Set
	vecErr  error
)

// vec returns an array from the vendored connectedhomeip sources (commit 3e201930b301).
func vec(t *testing.T, name string) []byte {
	t.Helper()
	vecOnce.Do(func() {
		vecs, vecErr = chipvec.Load("../third_party/connectedhomeip",
			"credentials-tests/CHIPCert_test_vectors.cpp", "case-tests/TestFabricTable.cpp",
			"case-tests/TestGroupDataProvider.cpp", "case-tests/TestCASESession.cpp")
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

// CHIP test identities (CHIPCert_test_vectors.h).
const (
	node01_01 = 0xDEDEDEDE00010001
	node01_02 = 0xDEDEDEDE00010002
	node02_01 = 0xDEDEDEDE00020001
	fabric1D  = 0xFAB000000000001D // Node01_01, Node01_02 and Node02_01
)

// testCertNotBefore is the not-before of every CHIP test certificate: 2020-10-15 14:23:43 UTC.
var testCertNotBefore = time.Date(2020, 10, 15, 14, 23, 43, 0, time.UTC)

// chipFabric is LoadTestFabric_Node01_01 / _Node01_02 / _Node02_01 (TestFabricTable.cpp:102-200).
func chipFabric(t *testing.T, node string) NewFabric {
	t.Helper()
	key, err := mcrypto.NewPrivateKey(vec(t, "sTestCert_"+node+"_PrivateKey"))
	if err != nil {
		t.Fatal(err)
	}
	n := NewFabric{Key: key, VendorID: 0xFFF1, NOC: vec(t, "sTestCert_"+node+"_Chip"), IPK: make([]byte, 16)}
	switch node {
	case "Node01_01":
		n.RCAC, n.ICAC = vec(t, "sTestCert_Root01_Chip"), vec(t, "sTestCert_ICA01_Chip")
	case "Node01_02":
		n.RCAC = vec(t, "sTestCert_Root01_Chip")
	case "Node02_01":
		n.RCAC, n.ICAC = vec(t, "sTestCert_Root02_Chip"), vec(t, "sTestCert_ICA02_Chip")
	}
	return n
}

func newTable(t *testing.T, s storage.Store, build time.Time) *Table {
	t.Helper()
	tb, err := New(Config{Store: s, BuildTime: build})
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

// newCA is CHIP's TestOnlyLocalCertificateAuthority with an ICAC.
func newCA(t *testing.T, icac bool) *testca.CA {
	t.Helper()
	ca, err := testca.New(0xCACACACA00000001, icac, 0, testca.DefaultNotBefore, testca.DefaultNotAfter)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func issue(t *testing.T, ca *testca.CA, fabricID, nodeID uint64) NewFabric {
	t.Helper()
	ch, err := ca.Issue(fabricID, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	return NewFabric{RCAC: ch.RCAC, ICAC: ch.ICAC, NOC: ch.NOC, Key: ch.Key, VendorID: 0xFFF1, IPK: make([]byte, 16)}
}

func epoch(t time.Time) uint32 {
	s, _ := cert.ToEpoch(t)
	return s
}
