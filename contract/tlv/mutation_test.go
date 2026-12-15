package tlvcontract

import (
	"strings"
	"testing"

	"github.com/Domktorymysli/vclu-loom/tlv"
)

// mapValues rewrites every value of a tree, children first.
func mapValues(vs []tlv.Value, f func(tlv.Value) tlv.Value) []tlv.Value {
	out := make([]tlv.Value, len(vs))
	for i, v := range vs {
		v.Children = mapValues(v.Children, f)
		out[i] = f(v)
	}
	return out
}

func brokenEncoder(f func(tlv.Value) tlv.Value) codec {
	return codec{
		encode: func(vs []tlv.Value) ([]byte, error) { return tlv.Encode(mapValues(vs, f)) },
		decode: tlv.Decode,
	}
}

func brokenDecoder(f func(tlv.Value) tlv.Value) codec {
	return codec{
		encode: tlv.Encode,
		decode: func(b []byte) ([]tlv.Value, error) {
			vs, err := tlv.Decode(b)
			return mapValues(vs, f), err
		},
	}
}

// Each mutant is a plausible codec bug; the contract must report every one.
var mutants = []struct {
	name  string
	c     codec
	where string // direction expected in the report
}{
	{"decoder without sign extension of 1-byte ints", brokenDecoder(func(v tlv.Value) tlv.Value {
		if v.Kind == tlv.KindInt && v.Int < 0 && v.Int >= -128 {
			v.Int = int64(uint8(v.Int))
		}
		return v
	}), "(b)"},
	{"encoder narrows ints to 32 bits", brokenEncoder(func(v tlv.Value) tlv.Value {
		if v.Kind == tlv.KindInt {
			v.Int = int64(int32(v.Int))
		}
		return v
	}), "(a)"},
	{"encoder writes float64 as float32", brokenEncoder(func(v tlv.Value) tlv.Value {
		if v.Kind == tlv.KindFloat {
			v.Float32 = true
		}
		return v
	}), "(a)"},
	{"encoder drops context tags in lists", brokenEncoder(func(v tlv.Value) tlv.Value {
		if v.Kind == tlv.KindList {
			for i := range v.Children {
				v.Children[i].Tag = tlv.Anonymous()
			}
		}
		return v
	}), "(a)"},
	{"encoder writes implicit-profile tags as common", brokenEncoder(func(v tlv.Value) tlv.Value {
		if v.Tag.Kind == tlv.TagImplicitProfile {
			v.Tag.Kind = tlv.TagCommonProfile
		}
		return v
	}), "(a)"},
	{"decoder loses the vendor of fully-qualified tags", brokenDecoder(func(v tlv.Value) tlv.Value {
		if v.Tag.Kind == tlv.TagFullyQualified {
			v.Tag.Vendor = 0
		}
		return v
	}), "(b)"},
	{"decoder drops the last byte of octet strings", brokenDecoder(func(v tlv.Value) tlv.Value {
		if v.Kind == tlv.KindBytes && len(v.Bytes) > 0 {
			v.Bytes = v.Bytes[:len(v.Bytes)-1]
		}
		return v
	}), "(b)"},
	{"decoder treats uints as ints", brokenDecoder(func(v tlv.Value) tlv.Value {
		if v.Kind == tlv.KindUint {
			v.Kind, v.Int = tlv.KindInt, int64(v.Uint)
		}
		return v
	}), "(b)"},
}

func TestContractCatchesMutants(t *testing.T) {
	ref := needReference(t)
	in := newGen(seed + 2).trees(300)
	for _, m := range mutants {
		t.Run(m.name, func(t *testing.T) {
			rep := runContract(t, ref, m.c, in)
			if len(rep.mismatches) == 0 {
				t.Fatalf("contract did not notice: %s", rep.summary())
			}
			found := false
			for _, s := range rep.mismatches {
				found = found || strings.Contains(s, " "+m.where)
			}
			if !found {
				t.Errorf("no %s mismatch; first: %s", m.where, rep.mismatches[0])
			}
			t.Logf("%s; first: %s", rep.summary(), rep.mismatches[0])
		})
	}
}

// A wider-than-needed encoding of the same values only shows in the bytes.
func TestContractCatchesNonMinimalWidth(t *testing.T) {
	ref := needReference(t)
	in := [][]tlv.Value{{{Kind: tlv.KindUint, Uint: 42}}}
	c := codec{
		encode: func([]tlv.Value) ([]byte, error) { return []byte{0x05, 0x2A, 0x00}, nil }, // uint16 42
		decode: tlv.Decode,
	}
	rep := runContract(t, ref, c, in)
	if len(rep.mismatches) != 1 || !strings.Contains(rep.mismatches[0], "bytes") {
		t.Fatalf("want one bytes mismatch, got %v", rep.mismatches)
	}
}

// The comparison itself, without the reference.
func TestDiff(t *testing.T) {
	f := func(bits uint64) node { return node{Tag: jtag{Kind: "anon"}, K: "f64", Bits: bits} }
	nan1, nan2 := uint64(0x7FF8000000000001), uint64(0xFFF8000000000000)
	cases := []struct {
		name       string
		want, got  node
		mismatches int
	}{
		{"NaN payloads are equal values", f(nan1), f(nan2), 0},
		{"-0 differs from 0", f(0x8000000000000000), f(0), 1},
		{"NaN differs from a number", f(nan1), f(0x3FF0000000000000), 1},
		{"width is ignored", node{K: "int", I: 1, W: 1}, node{K: "int", I: 1, W: 8}, 0},
		{"int vs uint", node{K: "int", I: 1}, node{K: "uint", U: 1}, 1},
		{"tag", node{Tag: jtag{Kind: "ctx", Num: 1}, K: "null"}, node{Tag: jtag{Kind: "ctx", Num: 2}, K: "null"}, 1},
		{"child count", node{K: "array", C: []node{{K: "null"}}}, node{K: "array"}, 1},
		{"invalid UTF-8 seen by the reference", node{K: "str", Hex: "ff"}, node{K: "str", Hex: "ff", BadUTF8: true}, 1},
	}
	for _, c := range cases {
		if got := diffNode("", c.want, c.got); len(got) != c.mismatches {
			t.Errorf("%s: %d mismatches, want %d: %v", c.name, len(got), c.mismatches, got)
		}
	}
}
