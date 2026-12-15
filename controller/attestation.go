package controller

import (
	"bytes"
	"embed"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Domktorymysli/vclu-loom/cert"
)

// TrustStore finds a Product Attestation Authority by its subject key identifier (6.2.3.1);
// production stores come from the DCL. It is called on the loop: no network.
type TrustStore interface {
	PAA(skid []byte) (der []byte, err error)
}

// ErrUntrusted is attestation that failed the policy.
var ErrUntrusted = errors.New("controller: device attestation failed")

// AttestationConfig is the device attestation policy (6.2.3). Failures are rejected; there
// is no override but AllowTestDevices.
type AttestationConfig struct {
	// PAAs are the trusted roots, e.g. DirTrustStore over a DCL export; nil trusts none.
	PAAs TrustStore
	// CDKeys verify Certification Declarations; nil means the CSA signing keys.
	CDKeys cert.CDKeys
	// AllowTestDevices also trusts connectedhomeip's test PAAs and test CD signing key, and
	// accepts Certification Declarations of type development and test.
	AllowTestDevices bool
}

// CSA Certification Declaration signing keys and the connectedhomeip test key, from
// src/credentials/attestation_verifier/DefaultDeviceAttestationVerifier.cpp at 3e201930
// (gCdSigningKey001-005, gTestCdPubkey): key identifier, public key.
var (
	csaCDKeys = [][2]string{
		{"fe343f959947763b61ee4539131338494fe67d8e", "04cdeee93e44f8b72be3d1a9c07e21968b9afff3b403f05e1669d7b1e5caee6fc7714b42e7e23695e92cd7635473a280ae688f37bb9489e11629b9b94ff7b09929"},
		{"dd04db585b214c1c581587e6568df487b6ddc701", "04031937e8f94251045df27457bb46253ee3754e8c12ae28557d8027b9d4c356d91b408cff32275017b25f8c8ba20516d5c83af2b724128013dfcc8f95d200a90b"},
		{"471035e7c04eaaa8be7c4d4c13e3e4c20995a84b", "049f575cd5fdb7521f10a4df31f073912b614728f2d37f5b6b96bc2cbf7c0b119690577d555d21a09660a8b082a339ea530f7a812d8693b56fd764185fabcd32f5"},
		{"f68603a3692e981072419ea1e1ab3854bd7795d3", "047cfc8d8810a89cf4fa191778f2afec78f8517a97a3e57fc213bad888e3611e74ffb684bdeba8a68b25234a5c358f373bab9b6d304e1306dd7620a528d1161c0b"},
		{"637f2634ad62eafe6af662efb96f6fd2fcbffc2f", "04438a52c662a2a6d72647f95eb753136ee4ae0fdb3aa9c16931426b3d0867f9103ae7d7a1b887e9f813a6f26f76bbcda93593787c12778ca8f2975dc45a2042f9"},
	}
	testCDKey = [2]string{"62fa823359acfaa9963e1cfa140addf504f37160", "043c398922452b55caf389c25bd1bca4656952ccb90e8869249ad8474653014cbf95d687965e036b521c51037e6b8cedefca1eb44046694fa08882eed6519decba"}
)

// connectedhomeip's test PAAs (credentials/test/attestation/Chip-Test-PAA-*-Cert.der at 3e201930).
//
//go:embed testpaa/*.der
var testPAAs embed.FS

func addKey(k cert.CDKeys, pair [2]string) {
	kid, _ := hex.DecodeString(pair[0])
	pub, _ := hex.DecodeString(pair[1])
	_ = k.Add(kid, pub)
}

// CSAKeys returns the CSA Certification Declaration signing keys.
func CSAKeys() cert.CDKeys {
	k := cert.CDKeys{}
	for _, p := range csaCDKeys {
		addKey(k, p)
	}
	return k
}

func testPAAStore() cert.PAAStore {
	s := cert.PAAStore{}
	entries, _ := testPAAs.ReadDir("testpaa")
	for _, e := range entries {
		b, _ := testPAAs.ReadFile("testpaa/" + e.Name())
		_ = s.Add(b)
	}
	return s
}

// DirTrustStore loads every .der and .pem PAA in dir, as python-matter-server's
// --paa-root-cert-dir. Files that do not parse are skipped and named in the error.
func DirTrustStore(dir string) (cert.PAAStore, error) {
	s := cert.PAAStore{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var bad []string
	for _, e := range entries {
		name := e.Name()
		ext := strings.ToLower(filepath.Ext(name))
		if e.IsDir() || (ext != ".der" && ext != ".pem") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // the operator's PAA directory
		if err != nil {
			bad = append(bad, name)
			continue
		}
		if ext == ".pem" {
			blk, _ := pem.Decode(b)
			if blk == nil {
				bad = append(bad, name)
				continue
			}
			b = blk.Bytes
		}
		if err := s.Add(b); err != nil {
			bad = append(bad, name)
		}
	}
	if len(bad) > 0 {
		return s, fmt.Errorf("controller: PAAs not loaded: %s", strings.Join(bad, ", "))
	}
	return s, nil
}

// PAA makes cert.PAAStore a TrustStore.
type paaStore cert.PAAStore

func (s paaStore) PAA(skid []byte) ([]byte, error) {
	a, err := cert.PAAStore(s).Lookup(skid)
	if err != nil {
		return nil, err
	}
	return a.X509.Raw, nil
}

// StoreOf adapts a cert.PAAStore.
func StoreOf(s cert.PAAStore) TrustStore { return paaStore(s) }

// verify applies the policy and returns the attested chain.
func (a AttestationConfig) verify(info cert.AttestationInfo) (*cert.Attestation, error) {
	pai, err := cert.ParseAttestationCert(info.PAI)
	if err != nil {
		return nil, fmt.Errorf("%w: PAI: %w", ErrUntrusted, err)
	}
	paas := cert.PAAStore{}
	skid := pai.X509.AuthorityKeyId
	if a.PAAs != nil {
		if der, err := a.PAAs.PAA(skid); err == nil {
			if err := paas.Add(der); err != nil {
				return nil, fmt.Errorf("%w: PAA from the trust store: %w", ErrUntrusted, err)
			}
		}
	}
	if a.AllowTestDevices {
		for k, v := range testPAAStore() {
			if _, ok := paas[k]; !ok {
				paas[k] = v
			}
		}
	}
	keys := a.CDKeys
	if keys == nil {
		keys = CSAKeys()
	}
	if a.AllowTestDevices {
		k := cert.CDKeys{}
		for id, pub := range keys {
			k[id] = pub
		}
		addKey(k, testCDKey)
		keys = k
	}
	att, err := cert.VerifyAttestation(info, paas, keys)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUntrusted, err)
	}
	// A CD of type development and test (0) only with test devices allowed; the test key
	// signs nothing else (DefaultDACVerifier::ValidateCertificationDeclarationSignature).
	if att.CD.CertificationType == 0 && !a.AllowTestDevices {
		return nil, fmt.Errorf("%w: development Certification Declaration", ErrUntrusted)
	}
	if signedByTestKey(info.Elements) && att.CD.CertificationType != 0 {
		return nil, fmt.Errorf("%w: test key on a certified Certification Declaration", ErrUntrusted)
	}
	return att, nil
}

func signedByTestKey(elements []byte) bool {
	e, err := cert.DecodeAttestationElements(elements)
	if err != nil {
		return false
	}
	cd, err := cert.ParseCD(e.CertificationDeclaration)
	if err != nil {
		return false
	}
	kid, _ := hex.DecodeString(testCDKey[0])
	return bytes.Equal(cd.KeyID, kid)
}
