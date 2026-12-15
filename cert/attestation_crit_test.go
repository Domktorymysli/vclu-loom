package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"
)

// attChain issues PAA → PAI → DAC with crypto/x509; extra goes into the DAC, paiExtra into the PAI.
func attChain(t *testing.T, paiExtra, extra []pkix.Extension) (dac, pai []byte, store PAAStore) {
	t.Helper()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	name := func(cn string, ids ...string) pkix.Name {
		n := pkix.Name{CommonName: cn}
		for i, v := range ids {
			n.ExtraNames = append(n.ExtraNames, pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 37244, 2, i + 1}, Value: v})
		}
		return n
	}
	from, to := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2034, 1, 1, 0, 0, 0, 0, time.UTC)
	paaKey, paiKey, dacKey := key(), key(), key()
	paaT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: name("PAA", "FFF1"), NotBefore: from, NotAfter: to,
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	paaDER, err := x509.CreateCertificate(rand.Reader, paaT, paaT, &paaKey.PublicKey, paaKey)
	if err != nil {
		t.Fatal(err)
	}
	paa, _ := x509.ParseCertificate(paaDER)
	paiT := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: name("PAI", "FFF1", "8000"), NotBefore: from, NotAfter: to,
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtraExtensions: paiExtra}
	if pai, err = x509.CreateCertificate(rand.Reader, paiT, paa, &paiKey.PublicKey, paaKey); err != nil {
		t.Fatal(err)
	}
	paiC, _ := x509.ParseCertificate(pai)
	dacT := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: name("DAC", "FFF1", "8000"), NotBefore: from, NotAfter: to,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, SubjectKeyId: KeyID([]byte{1}), ExtraExtensions: extra}
	if dac, err = x509.CreateCertificate(rand.Reader, dacT, paiC, &dacKey.PublicKey, paiKey); err != nil {
		t.Fatal(err)
	}
	store = PAAStore{}
	if err := store.Add(paaDER); err != nil {
		t.Fatal(err)
	}
	return dac, pai, store
}

// RFC 5280 4.2: a critical extension that is not processed fails the certificate.
func TestAttestationCriticalExtensions(t *testing.T) {
	dac, pai, store := attChain(t, nil, nil)
	if _, err := VerifyAttestationChain(dac, pai, store); err != nil {
		t.Fatalf("plain chain: %v", err)
	}
	for name, e := range map[string]pkix.Extension{
		"unknown OID":        {Id: asn1.ObjectIdentifier{1, 2, 3, 4, 5}, Critical: true, Value: []byte{5, 0}},
		"policy constraints": {Id: asn1.ObjectIdentifier{2, 5, 29, 36}, Critical: true, Value: []byte{0x30, 0x03, 0x80, 0x01, 0x00}},
		"name constraints":   {Id: asn1.ObjectIdentifier{2, 5, 29, 30}, Critical: true, Value: []byte{0x30, 0x08, 0xa0, 0x06, 0x30, 0x04, 0x82, 0x02, 0x61, 0x62}},
	} {
		dac, pai, store := attChain(t, nil, []pkix.Extension{e})
		if _, err := VerifyAttestationChain(dac, pai, store); !errors.Is(err, ErrUsage) {
			t.Errorf("DAC with critical %s: %v", name, err)
		}
		dac, pai, store = attChain(t, []pkix.Extension{e}, nil)
		if _, err := VerifyAttestationChain(dac, pai, store); !errors.Is(err, ErrUsage) {
			t.Errorf("PAI with critical %s: %v", name, err)
		}
	}
	e := pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3, 4, 5}, Value: []byte{5, 0}}
	dac, pai, store = attChain(t, nil, []pkix.Extension{e})
	if _, err := VerifyAttestationChain(dac, pai, store); err != nil {
		t.Errorf("non-critical unknown extension: %v", err)
	}
}
