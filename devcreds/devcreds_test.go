package devcreds

import (
	"bytes"
	"encoding/pem"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/Domktorymysli/vclu-loom/cert"
	"github.com/Domktorymysli/vclu-loom/internal/chipvec"
)

var update = flag.Bool("update", false, "rewrite the embedded files from the vendored sources")

const examples = "../third_party/connectedhomeip/credentials-examples"

// The embedded files are the arrays of connectedhomeip src/credentials/examples at 3e201930.
func TestMatchesCHIPExamples(t *testing.T) {
	s, err := chipvec.Load(examples, "DeviceAttestationCredsExample.cpp", "ExampleDACs.cpp", "ExamplePAI.cpp")
	if err != nil {
		t.Fatal(err)
	}
	get := func(name string, i int) []byte {
		vs := s[name]
		if len(vs) <= i {
			t.Fatalf("%s: %d declarations", name, len(vs))
		}
		t.Logf("%s from %s", name, vs[i])
		return vs[i].Data
	}
	want := map[string][]byte{
		"dac.der": get("kDevelopmentDAC_Cert_FFF1_8000", 0),
		"dac.key": get("kDevelopmentDAC_PrivateKey_FFF1_8000", 0),
		"pai.der": get("kDevelopmentPAI_Cert_FFF1", 0),
		"cd.der":  get("kCdForAllExamples", 2), // the VID 0xFFF1 fallback, the third declaration
	}
	for name, b := range want {
		if *update {
			if err := os.WriteFile(filepath.Join("fff1_8000", name), b, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if !bytes.Equal(read(name), b) {
			t.Errorf("%s differs from the CHIP source; run go test -update", name)
		}
	}
}

// The credentials attest: DAC and PAI chain to the test PAA, the key is the DAC's,
// the CD verifies with the test CD signing key and names 0xFFF1/0x8000 (spec 6.2.3.1).
func TestAttestationVerifies(t *testing.T) {
	paas := cert.PAAStore{}
	paa, err := os.ReadFile("../third_party/connectedhomeip/credentials/paa-root-certs/Chip-Test-PAA-FFF1-Cert.der")
	if err != nil {
		t.Fatal(err)
	}
	if err := paas.Add(paa); err != nil {
		t.Fatal(err)
	}
	// The example CD is signed with CD signing key 001 of the CSA "Matter Certification
	// and Testing CA" (DefaultDeviceAttestationVerifier.cpp:146), trusted by chip-tool.
	v, err := chipvec.Load(examples, "DefaultDeviceAttestationVerifier.cpp")
	if err != nil {
		t.Fatal(err)
	}
	testKid, _ := v.Get("gCdSigningKey001Kid")
	testKey, _ := v.Get("gCdSigningKey001PubkeyBytes")
	pemBytes, err := os.ReadFile("../third_party/connectedhomeip/credentials/certification-declaration/Chip-Test-CD-Signing-Cert.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		t.Fatal("no PEM block")
	}
	signer, err := cert.ParseAttestationCert(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	cdKeys := cert.CDKeys{}
	if err := cdKeys.Add(signer.X509.SubjectKeyId, signer.PublicKey); err != nil {
		t.Fatal(err)
	}
	if err := cdKeys.Add(testKid.Data, testKey.Data); err != nil {
		t.Fatal(err)
	}
	att := Attestation() // what a node.Config takes
	nonce, challenge := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 16)
	elements, err := (&cert.AttestationElements{CertificationDeclaration: att.CD, AttestationNonce: nonce}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := att.Key.Sign(cert.TBS(elements, challenge))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cert.VerifyAttestation(cert.AttestationInfo{Elements: elements, Challenge: challenge, Signature: sig,
		DAC: att.DAC, PAI: att.PAI, Nonce: nonce, VendorID: VendorID, ProductID: ProductID}, paas, cdKeys); err != nil {
		t.Fatal(err)
	}
}
