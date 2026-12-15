// Package chipvec reads the byte arrays declared in connectedhomeip test sources vendored
// unchanged under third_party/connectedhomeip, so ported tests can name the file and line
// of every vector. Test helper only; nothing in the library imports it.
package chipvec

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Vector is one array: where it is declared, its bytes, and for lists of ByteSpan(name) the names.
type Vector struct {
	File string
	Line int
	Data []byte
	Refs []string
}

func (v Vector) String() string { return v.File + ":" + strconv.Itoa(v.Line) }

// Set maps an array name (a trailing _Array dropped) to its declarations in file order.
type Set map[string][]Vector

// One declaration: "name[...] = {" or "name((const uint8_t[]){".
var (
	declRE = regexp.MustCompile(`(\w+)\s*(?:\[[^\]=;]*\]\s*=\s*\{|\(\(const uint8_t\[\]\)\{)`)
	byteRE = regexp.MustCompile(`0x([0-9a-fA-F]{2})\b`)
	refRE  = regexp.MustCompile(`ByteSpan\((\w+)\)`)
)

// Load reads the files (paths relative to dir) and collects their arrays.
func Load(dir string, files ...string) (Set, error) {
	s := Set{}
	for _, f := range files {
		src, err := os.ReadFile(filepath.Join(dir, f)) //nolint:gosec // test vectors named by the tests
		if err != nil {
			return nil, err
		}
		text := string(src)
		name := filepath.Base(f)
		for _, m := range declRE.FindAllStringSubmatchIndex(text, -1) {
			end := strings.Index(text[m[1]:], "}")
			if end < 0 {
				continue
			}
			body := text[m[1] : m[1]+end]
			v := Vector{File: name, Line: strings.Count(text[:m[0]], "\n") + 1}
			for _, b := range byteRE.FindAllStringSubmatch(body, -1) {
				x, _ := strconv.ParseUint(b[1], 16, 8)
				v.Data = append(v.Data, byte(x))
			}
			for _, r := range refRE.FindAllStringSubmatch(body, -1) {
				v.Refs = append(v.Refs, r[1])
			}
			key := strings.TrimSuffix(text[m[2]:m[3]], "_Array")
			s[key] = append(s[key], v)
		}
	}
	return s, nil
}

// Get returns the first non-empty array with this name.
func (s Set) Get(name string) (Vector, error) {
	for _, v := range s[name] {
		if len(v.Data) > 0 {
			return v, nil
		}
	}
	return Vector{}, fmt.Errorf("chipvec: vector %s not found", name)
}
