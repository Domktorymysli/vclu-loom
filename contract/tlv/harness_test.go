// Package tlvcontract checks package tlv against the connectedhomeip python
// TLV codec (third_party/connectedhomeip/python-tlv). Run with make contract.
package tlvcontract

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/Domktorymysli/vclu-loom/tlv"
)

// EnvVar turns the contract on; without it the tests that need python3 skip.
const EnvVar = "LOOM_CONTRACT"

// jtag and node are the JSON form shared with ref.py.
type jtag struct {
	Kind    string `json:"kind"`
	Vendor  uint16 `json:"vendor,omitempty"`
	Profile uint16 `json:"profile,omitempty"`
	Num     uint32 `json:"num,omitempty"`
}

type node struct {
	Tag     jtag   `json:"tag"`
	K       string `json:"k"`
	I       int64  `json:"i,omitempty"`
	U       uint64 `json:"u,omitempty"`
	B       bool   `json:"b,omitempty"`
	Bits    uint64 `json:"bits,omitempty"`
	Hex     string `json:"hex,omitempty"`
	C       []node `json:"c,omitempty"`
	W       int    `json:"w,omitempty"`       // width the reference decoded; informational
	BadUTF8 bool   `json:"badutf8,omitempty"` // reference fell back to bytes
}

func toTag(t tlv.Tag) jtag {
	switch t.Kind {
	case tlv.TagContext:
		return jtag{Kind: "ctx", Num: t.Number}
	case tlv.TagCommonProfile:
		return jtag{Kind: "common", Num: t.Number}
	case tlv.TagImplicitProfile:
		return jtag{Kind: "implicit", Num: t.Number}
	case tlv.TagFullyQualified:
		return jtag{Kind: "fq", Vendor: t.Vendor, Profile: t.Profile, Num: t.Number}
	}
	return jtag{Kind: "anon"}
}

func toNode(v tlv.Value) node {
	n := node{Tag: toTag(v.Tag)}
	switch v.Kind {
	case tlv.KindInt:
		n.K, n.I = "int", v.Int
	case tlv.KindUint:
		n.K, n.U = "uint", v.Uint
	case tlv.KindBool:
		n.K, n.B = "bool", v.Bool
	case tlv.KindFloat:
		if v.Float32 {
			n.K, n.Bits = "f32", uint64(math.Float32bits(float32(v.Float)))
		} else {
			n.K, n.Bits = "f64", math.Float64bits(v.Float)
		}
	case tlv.KindString:
		n.K, n.Hex = "str", hex.EncodeToString([]byte(v.Str))
	case tlv.KindBytes:
		n.K, n.Hex = "bytes", hex.EncodeToString(v.Bytes)
	case tlv.KindNull:
		n.K = "null"
	case tlv.KindStruct, tlv.KindArray, tlv.KindList:
		n.K = map[tlv.Kind]string{tlv.KindStruct: "struct", tlv.KindArray: "array", tlv.KindList: "list"}[v.Kind]
		n.C = toNodes(v.Children)
	default:
		n.K = "invalid:" + v.Kind.String()
	}
	return n
}

func toNodes(vs []tlv.Value) []node {
	out := make([]node, 0, len(vs))
	for _, v := range vs {
		out = append(out, toNode(v))
	}
	return out
}

// diff lists every difference between want and got; widths are ignored.
func diff(path string, want, got []node) []string {
	var out []string
	if len(want) != len(got) {
		out = append(out, fmt.Sprintf("%s: %d elements, got %d", path, len(want), len(got)))
	}
	for i := 0; i < len(want) && i < len(got); i++ {
		out = append(out, diffNode(fmt.Sprintf("%s[%d]", path, i), want[i], got[i])...)
	}
	return out
}

func diffNode(path string, w, g node) []string {
	if w.Tag != g.Tag {
		return []string{fmt.Sprintf("%s: tag %+v, got %+v", path, w.Tag, g.Tag)}
	}
	if w.K != g.K {
		return []string{fmt.Sprintf("%s: kind %s, got %s", path, w.K, g.K)}
	}
	if g.BadUTF8 {
		return []string{fmt.Sprintf("%s: reference saw invalid UTF-8", path)}
	}
	same := true
	switch w.K {
	case "int":
		same = w.I == g.I
	case "uint":
		same = w.U == g.U
	case "bool":
		same = w.B == g.B
	case "f32":
		same = w.Bits == g.Bits || isNaN32(w.Bits) && isNaN32(g.Bits)
	case "f64":
		same = w.Bits == g.Bits || isNaN64(w.Bits) && isNaN64(g.Bits)
	case "str", "bytes":
		same = w.Hex == g.Hex
	case "struct", "array", "list":
		return diff(path, w.C, g.C)
	}
	if !same {
		return []string{fmt.Sprintf("%s: %s value %s, got %s", path, w.K, show(w), show(g))}
	}
	return nil
}

func isNaN32(b uint64) bool { return math.IsNaN(float64(math.Float32frombits(uint32(b)))) }
func isNaN64(b uint64) bool { return math.IsNaN(math.Float64frombits(b)) }

func show(n node) string {
	switch n.K {
	case "int":
		return fmt.Sprint(n.I)
	case "uint":
		return fmt.Sprint(n.U)
	case "bool":
		return fmt.Sprint(n.B)
	case "f32", "f64":
		return fmt.Sprintf("bits %#x", n.Bits)
	}
	return truncate(n.Hex)
}

func truncate(s string) string {
	if len(s) > 64 {
		return s[:64] + "..."
	}
	return s
}

// reference runs ref.py; one process per batch.
type reference struct{ script string }

type refRequest struct {
	Encode [][]node `json:"encode"`
	Decode []string `json:"decode"`
}

type refEncoded struct {
	Hex   string `json:"hex"`
	Error string `json:"error"`
}

type refDecoded struct {
	Values []node `json:"values"`
	Error  string `json:"error"`
}

type refResponse struct {
	Encode []refEncoded `json:"encode"`
	Decode []refDecoded `json:"decode"`
}

// needReference skips unless EnvVar is set, and fails if python3 is missing then.
func needReference(t *testing.T) *reference {
	t.Helper()
	if os.Getenv(EnvVar) == "" {
		t.Skipf("set %s=1 (make contract) to check against the connectedhomeip reference", EnvVar)
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Fatalf("%s is set but python3 is not on PATH: %v", EnvVar, err)
	}
	_, file, _, _ := runtime.Caller(0)
	return &reference{script: filepath.Join(filepath.Dir(file), "ref.py")}
}

func (r *reference) call(t *testing.T, req refRequest) refResponse {
	t.Helper()
	in, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "-B", r.script)
	cmd.Stdin = bytes.NewReader(in)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("ref.py: %v\n%s", err, stderr.String())
	}
	var resp refResponse
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatalf("ref.py output: %v", err)
	}
	if len(resp.Encode) != len(req.Encode) || len(resp.Decode) != len(req.Decode) {
		t.Fatalf("ref.py answered %d/%d of %d/%d", len(resp.Encode), len(resp.Decode), len(req.Encode), len(req.Decode))
	}
	return resp
}

// codec is the implementation under test; mutation tests swap in broken ones.
type codec struct {
	encode func([]tlv.Value) ([]byte, error)
	decode func([]byte) ([]tlv.Value, error)
}

var realCodec = codec{encode: tlv.Encode, decode: tlv.Decode}

// report is the outcome of one contract run.
type report struct {
	trees      int
	mismatches []string
	known      map[string]int // legitimate differences, by category
}

func (r *report) fail(i int, dir string, msgs ...string) {
	for _, m := range msgs {
		r.mismatches = append(r.mismatches, fmt.Sprintf("tree %d %s: %s", i, dir, m))
	}
}

func (r *report) summary() string {
	keys := make([]string, 0, len(r.known))
	for k := range r.known {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	fmt.Fprintf(&b, "%d trees, %d mismatches", r.trees, len(r.mismatches))
	for _, k := range keys {
		fmt.Fprintf(&b, "; known %s: %d", k, r.known[k])
	}
	return b.String()
}

// runContract checks both directions for every tree:
// (a) our encoding decodes in the reference to the same values;
// (b) the reference encoding decodes with ours to the same values;
// and the two encodings are byte-identical.
func runContract(t *testing.T, ref *reference, c codec, trees [][]tlv.Value) report {
	t.Helper()
	rep := report{trees: len(trees), known: map[string]int{}}
	ours := make([][]byte, len(trees))
	req := refRequest{}
	for i, tree := range trees {
		req.Encode = append(req.Encode, toNodes(tree))
		b, err := c.encode(tree)
		if err != nil {
			rep.fail(i, "encode", err.Error())
		}
		ours[i] = b
		req.Decode = append(req.Decode, hex.EncodeToString(b))
	}
	resp := ref.call(t, req)
	for i, tree := range trees {
		want := canonical(toNodes(tree))
		if ours[i] != nil {
			if d := resp.Decode[i]; d.Error != "" {
				rep.fail(i, "(a) reference decode", d.Error)
			} else {
				rep.fail(i, "(a)", diff("", want, d.Values)...)
			}
		}
		e := resp.Encode[i]
		if e.Error != "" {
			if k := refCannotWrite(tree); k != "" {
				rep.known[k]++
				continue
			}
			rep.fail(i, "(b) reference encode", e.Error)
			continue
		}
		refBytes, _ := hex.DecodeString(e.Hex)
		got, err := c.decode(refBytes)
		if err != nil {
			rep.fail(i, "(b) decode", fmt.Sprintf("%v on %s", err, truncate(e.Hex)))
		} else if d := diff("", want, toNodes(got)); len(d) > 0 {
			rep.fail(i, "(b)", d...)
		}
		if ours[i] != nil && !bytes.Equal(ours[i], refBytes) {
			rep.fail(i, "bytes", fmt.Sprintf("ours %s, reference %s", truncate(hex.EncodeToString(ours[i])), truncate(e.Hex)))
		}
	}
	return rep
}
