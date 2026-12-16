// Package devcreds holds connectedhomeip's development attestation credentials for
// vendor 0xFFF1, product 0x8000 (src/credentials/examples, the ones the CHIP example
// apps use): DAC, PAI, the DAC private key and the test Certification Declaration.
// Attestation gives them as node.Config.Att.
//
// TEST ONLY. The key is public and the DAC chains to the public test PAA, so anyone
// can impersonate such a device; a product needs its own certified credentials (6.2).
// Commissioners treat them as a test device: chip-tool and Home Assistant accept them
// with the test PAAs, Apple Home shows an uncertified accessory, Google Home needs a
// developer project for VID 0xFFF1 / PID 0x8000. Secret scanners may flag the key file.
//
// The files are written from the vendored sources by `go test -update`.
package devcreds

import (
	"embed"

	"github.com/Domktorymysli/vclu-loom/behaviors/root"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
)

// Test vendor and product of the credentials; the node's BasicInfo and onboarding
// payload must name them.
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

// Attestation returns the credentials for node.Config.Att; test devices only.
func Attestation() root.Attestation {
	return root.Attestation{DAC: DAC(), PAI: PAI(), CD: CD(), Key: Key()}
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
