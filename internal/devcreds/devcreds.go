// Package devcreds holds connectedhomeip's development attestation credentials
// for vendor 0xFFF1, product 0x8000 (src/credentials/examples, the ones the CHIP
// example apps use): DAC, PAI, the DAC private key and the test Certification
// Declaration. For test devices only: they chain to the public test PAA.
// The files are written from the vendored sources by `go test -update`.
package devcreds

import (
	"embed"

	"github.com/Domktorymysli/vclu-loom/mcrypto"
)

// Test vendor and product of the credentials.
const (
	VendorID  = 0xFFF1
	ProductID = 0x8000
)

//go:embed fff1_8000
var files embed.FS

func read(name string) []byte {
	b, err := files.ReadFile("fff1_8000/" + name)
	if err != nil {
		panic("devcreds: missing " + name) // embedded at build time
	}
	return b
}

// DAC returns the Device Attestation Certificate (DER).
func DAC() []byte { return read("dac.der") }

// PAI returns the Product Attestation Intermediate certificate (DER).
func PAI() []byte { return read("pai.der") }

// CD returns the test Certification Declaration (CMS, DER).
func CD() []byte { return read("cd.der") }

// Key returns the DAC private key.
func Key() *mcrypto.PrivateKey {
	k, err := mcrypto.NewPrivateKey(read("dac.key"))
	if err != nil {
		panic("devcreds: bad key")
	}
	return k
}
