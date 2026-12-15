package controller

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/cert"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/internal/chipvec"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/securechannel"
	"github.com/Domktorymysli/vclu-loom/storage"
)

func now() time.Time { return stacktest.Epoch }

func verifyChain(t *testing.T, ch chain, nodeID, fabricID uint64, key []byte) {
	t.Helper()
	parse := func(b []byte) *cert.Cert {
		if b == nil {
			return nil
		}
		c, err := cert.ParseTLV(b)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	op, err := cert.VerifyOperational(parse(ch.RCAC), parse(ch.ICAC), parse(ch.NOC), cert.VerifyOptions{Now: now()})
	if err != nil {
		t.Fatal(err)
	}
	if op.NodeID != nodeID || op.FabricID != fabricID || !bytes.Equal(op.PublicKey, key) {
		t.Fatalf("%+v", op)
	}
}

// Ports of connectedhomeip src/controller/tests/TestExampleOperationalCredentialsIssuer.cpp at 3e201930.

func TestCHIPGeneratesDistinctRandomNodeIds(t *testing.T) { // :59, and SuccessfulyGeneratesRandomNodeId :72
	seen := map[uint64]bool{}
	for range 1000 {
		id, err := randomNodeID(rand.Reader, func(id uint64) bool { return seen[id] })
		if err != nil || id < minOperationalNodeID || id > maxOperationalNodeID || seen[id] {
			t.Fatalf("%#x %v", id, err)
		}
		seen[id] = true
	}
	// A source that only gives taken or non-operational IDs ends with an error, not a loop.
	zero := bytes.NewReader(make([]byte, 8*64))
	if _, err := randomNodeID(zero, func(uint64) bool { return false }); err == nil {
		t.Fatal("node ID 0 accepted")
	}
}

func TestCHIPGeneratesNOCChainAfterValidation(t *testing.T) { // :82
	for _, rootOnly := range []bool{false, true} {
		c, err := newCA(0x1111, rootOnly, rand.Reader, now)
		if err != nil {
			t.Fatal(err)
		}
		key, _ := mcrypto.GenerateKey()
		ch, err := c.issue(0x2222, key.PublicKey(), 0xABCD0001)
		if err != nil {
			t.Fatal(err)
		}
		if (ch.ICAC == nil) != rootOnly {
			t.Fatal("ICAC presence")
		}
		verifyChain(t, ch, 0x2222, 0x1111, key.PublicKey())
		// Out-of-range node IDs and bad keys are refused (GenerateNOCChainAfterValidation checks).
		if _, err := c.issue(0, key.PublicKey()); err == nil {
			t.Fatal("node 0")
		}
		if _, err := c.issue(0xFFFF_FFF0_0000_0000, key.PublicKey()); err == nil {
			t.Fatal("non-operational node")
		}
		if _, err := c.issue(5, make([]byte, 65)); err == nil {
			t.Fatal("invalid key")
		}
	}
}

func TestCHIPGeneratesNOCChainWithDataInStorage(t *testing.T) { // :113
	s := storage.NewMemory()
	c, err := newCA(7, false, rand.Reader, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.save(s); err != nil {
		t.Fatal(err)
	}
	c2, err := loadCA(s, rand.Reader, now)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := mcrypto.GenerateKey()
	ch, err := c2.issue(9, key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	r1, _ := c.rcac.EncodeTLV()
	if !bytes.Equal(ch.RCAC, r1) || !bytes.Equal(c2.ipk, c.ipk) {
		t.Fatal("not the stored authority")
	}
	verifyChain(t, ch, 9, 7, key.PublicKey())
	// A damaged record fails, it is not replaced.
	_ = s.Set(keyCA, []byte("{"))
	if _, err := loadCA(s, rand.Reader, now); err == nil {
		t.Fatal("corrupt record loaded")
	}
	if _, err := loadCA(storage.NewMemory(), rand.Reader, now); !errors.Is(err, storage.ErrNotFound) {
		t.Fatal(err)
	}
}

// The CA keys reach a File store with mode 0600.
func TestCAKeysFileMode(t *testing.T) {
	dir := t.TempDir()
	s, err := storage.Dir(dir)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := newCA(1, false, rand.Reader, now)
	if err := c.save(s); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, keyCA))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal(fi, err)
	}
}

// The embedded CD keys are the vendored DefaultDeviceAttestationVerifier.cpp arrays.
func TestCDKeysMatchCHIP(t *testing.T) {
	v, err := chipvec.Load("../third_party/connectedhomeip/credentials-examples", "DefaultDeviceAttestationVerifier.cpp")
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"gCdSigningKey001", "gCdSigningKey002", "gCdSigningKey003", "gCdSigningKey004", "gCdSigningKey005"}
	for i, n := range names {
		kid, _ := v.Get(n + "Kid")
		pub, _ := v.Get(n + "PubkeyBytes")
		if hex.EncodeToString(kid.Data) != csaCDKeys[i][0] || hex.EncodeToString(pub.Data) != csaCDKeys[i][1] {
			t.Fatalf("%s differs", n)
		}
	}
	kid, _ := v.Get("gTestCdPubkeyKid")
	pub, _ := v.Get("gTestCdPubkeyBytes")
	if hex.EncodeToString(kid.Data) != testCDKey[0] || hex.EncodeToString(pub.Data) != testCDKey[1] {
		t.Fatal("test CD key differs")
	}
	for _, f := range []string{"Chip-Test-PAA-FFF1-Cert.der", "Chip-Test-PAA-NoVID-Cert.der"} {
		a, _ := os.ReadFile(filepath.Join("../third_party/connectedhomeip/credentials/paa-root-certs", f))
		b, _ := testPAAs.ReadFile("testpaa/" + f)
		if len(a) == 0 || !bytes.Equal(a, b) {
			t.Fatalf("%s differs", f)
		}
	}
	if len(testPAAStore()) != 2 {
		t.Fatal("test PAAs not loaded")
	}
	s, err := DirTrustStore("../third_party/connectedhomeip/credentials/paa-root-certs")
	if err != nil || len(s) != 2 {
		t.Fatal(len(s), err)
	}
}

// Ports of connectedhomeip src/controller/tests/TestCommissioningWindowOpener.cpp at 3e201930:
// the checks of CommissioningWindowOpener on its parameters (the command is built, not sent).
func TestCHIPCommissioningWindowOpener(t *testing.T) {
	salt := stacktest.Salt
	v, err := securechannel.NewPasscodeVerifier(20202021, 1000, salt)
	if err != nil {
		t.Fatal(err)
	}
	verifier := append(append([]byte{}, v.W0...), v.L...)
	// The serialized verifier of Test Set #01 (TestCommissioningWindowOpener.cpp:52).
	want, _ := hex.DecodeString("b96170aae803346884724fe9a3b287c30330c2a660375d17bb205a8cf1aecb350457f8ab79ee253ab6a8e46bb09e543ae422736de501e3db37d441fe344920d09548e4c18240630c4ff4913c53513839b7c07fcc0627a1b8573a149fcd1fa466cf")
	if !bytes.Equal(verifier, want) {
		t.Fatalf("verifier %x", verifier)
	}
	d := dm.Some[uint16](3840)
	for _, c := range []struct {
		name string
		o    WindowOptions
		ok   bool
	}{
		{"Verifier_Success (:70)", WindowOptions{Timeout: 300 * time.Second, Iterations: 1000, Discriminator: d, Salt: salt, Verifier: verifier}, true},
		{"Verifier_Failure_InvalidSalt (:85)", WindowOptions{Timeout: 300 * time.Second, Iterations: 1000, Discriminator: d, Salt: []byte{}, Verifier: verifier}, false},
		{"Verifier_Failure_InvalidVerifier (:100)", WindowOptions{Timeout: 300 * time.Second, Iterations: 1000, Discriminator: d, Salt: salt, Verifier: []byte{}}, false},
		{"Verifier_Failure_InvalidIteration (:115)", WindowOptions{Timeout: 300 * time.Second, Discriminator: d, Salt: salt, Verifier: verifier}, false},
		{"Passcode_Success (:130)", WindowOptions{Timeout: 300 * time.Second, Iterations: 1000, Discriminator: d, Passcode: 20202021, Salt: salt}, true},
		{"Passcode_Success_NoPin (:147)", WindowOptions{Timeout: 300 * time.Second, Iterations: 1000, Discriminator: d, Salt: salt}, true},
		{"Passcode_Success_NoSalt (:162)", WindowOptions{Timeout: 300 * time.Second, Iterations: 1000, Discriminator: d, Passcode: 20202021}, true},
		{"Passcode_Failure_InvalidIteration (:177)", WindowOptions{Timeout: 300 * time.Second, Iterations: 1, Discriminator: d}, false},
		{"timeout below 180 s", WindowOptions{Timeout: 100 * time.Second}, false},
		{"timeout over 900 s", WindowOptions{Timeout: 901 * time.Second}, false},
		{"discriminator over 12 bits", WindowOptions{Discriminator: dm.Some[uint16](0x1000)}, false},
		{"invalid passcode", WindowOptions{Passcode: 11111111}, false},
	} {
		req, pin, err := windowRequest(c.o, rand.Reader)
		if (err == nil) != c.ok {
			t.Fatalf("%s: %v", c.name, err)
		}
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("%s: %v", c.name, err)
			}
			continue
		}
		if req.Discriminator != 3840 && c.o.Discriminator.Present() || len(req.PAKEPasscodeVerifier) != verifierLength ||
			len(req.Salt) < MinSaltLength || req.CommissioningTimeout != 300 {
			t.Fatalf("%s: %+v", c.name, req)
		}
		if c.o.Verifier == nil {
			// The verifier sent is the one of the passcode returned.
			pv, _ := securechannel.NewPasscodeVerifier(pin, req.Iterations, req.Salt)
			if !bytes.Equal(req.PAKEPasscodeVerifier, append(append([]byte{}, pv.W0...), pv.L...)) {
				t.Fatalf("%s: verifier does not match the passcode", c.name)
			}
		}
	}
}
