package cert

// Loader for the connectedhomeip test sources vendored unchanged in
// third_party/connectedhomeip/credentials-tests and crypto-tests (src/credentials/tests and
// src/crypto/tests at commit 3e201930b3019c69194a6cc46f3505584dffdde0). It reads the byte arrays and the lists of
// ByteSpan(name) they declare, so every case names its file and line.

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const chipDir = "../third_party/connectedhomeip/"

type chipVector struct {
	file string
	line int
	data []byte
	refs []string // for lists of ByteSpan(name)
}

func (v chipVector) String() string { return v.file + ":" + strconv.Itoa(v.line) }

var (
	chipOnce    sync.Once
	chipVectors map[string][]chipVector
	chipErr     error
)

// One declaration: "name[] = {", "name[N] = {" or "name((const uint8_t[]){".
var declRE = regexp.MustCompile(`(\w+)\s*(?:\[\s*\w*\s*\]\s*=\s*\{|\(\(const uint8_t\[\]\)\{)`)
var byteRE = regexp.MustCompile(`0x([0-9a-fA-F]{2})\b`)
var refRE = regexp.MustCompile(`ByteSpan\((\w+)\)`)

func loadChip(t *testing.T) map[string][]chipVector {
	t.Helper()
	chipOnce.Do(func() {
		chipVectors = map[string][]chipVector{}
		for _, f := range []string{
			"CHIPCert_test_vectors.cpp", "CHIPCert_error_test_vectors.cpp", "CHIPCert_unit_test_vectors.cpp",
			"CHIPAttCert_test_vectors.cpp", "TestChipCert.cpp", "TestCertificationDeclaration.cpp",
			"TestDeviceAttestationCredentials.cpp", "../crypto-tests/DacValidationExplicitVectors.h",
			"../crypto-tests/TestChipCryptoPAL.cpp",
		} {
			src, err := os.ReadFile(chipDir + "credentials-tests/" + f)
			f = strings.TrimPrefix(f, "../crypto-tests/")
			if err != nil {
				chipErr = err
				return
			}
			s := string(src)
			for _, m := range declRE.FindAllStringSubmatchIndex(s, -1) {
				name := s[m[2]:m[3]]
				end := strings.Index(s[m[1]:], "}")
				if end < 0 {
					continue
				}
				body := s[m[1] : m[1]+end]
				v := chipVector{file: f, line: strings.Count(s[:m[0]], "\n") + 1}
				for _, b := range byteRE.FindAllStringSubmatch(body, -1) {
					x, _ := strconv.ParseUint(b[1], 16, 8)
					v.data = append(v.data, byte(x))
				}
				for _, r := range refRE.FindAllStringSubmatch(body, -1) {
					v.refs = append(v.refs, r[1])
				}
				name = strings.TrimSuffix(name, "_Array")
				chipVectors[name] = append(chipVectors[name], v)
			}
		}
	})
	if chipErr != nil {
		t.Fatal(chipErr)
	}
	return chipVectors
}

// vec returns the first array declared with this name (a trailing _Array is dropped).
func vec(t *testing.T, name string) chipVector {
	t.Helper()
	vs := loadChip(t)[name]
	if len(vs) == 0 || len(vs[0].data) == 0 {
		t.Fatalf("vector %s not found", name)
	}
	return vs[0]
}

// listN returns the names in a ByteSpan(name) list, which must have n entries, each a vector.
func listN(t *testing.T, name string, n int) []string {
	t.Helper()
	vs := loadChip(t)[name]
	if len(vs) == 0 || len(vs[0].refs) != n {
		t.Fatalf("list %s: want %d entries", name, n)
	}
	for _, r := range vs[0].refs {
		vec(t, r)
	}
	return vs[0].refs
}

// vecAfter returns the first array with this name declared at or after line (for arrays
// that several tests declare locally under the same name).
func vecAfter(t *testing.T, name string, line int) []byte {
	t.Helper()
	for _, v := range loadChip(t)[name] {
		if v.line >= line && len(v.data) > 0 {
			return v.data
		}
	}
	t.Fatalf("vector %s after line %d not found", name, line)
	return nil
}
