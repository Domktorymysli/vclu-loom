package tlvcontract

import (
	"encoding/hex"
	"testing"

	"github.com/Domktorymysli/vclu-loom/tlv"
)

const (
	seed  = 20261213
	trees = 3000
)

func TestContract(t *testing.T) {
	ref := needReference(t)
	rep := runContract(t, ref, realCodec, newGen(seed).trees(trees))
	t.Log(rep.summary())
	for i, m := range rep.mismatches {
		if i == 20 {
			t.Errorf("... and %d more", len(rep.mismatches)-20)
			break
		}
		t.Error(m)
	}
}

// The reference writer packs five values into a four-field struct for 8-byte
// fully-qualified tags. This notices when upstream fixes it, so the
// refCannotWrite exception can go.
func TestReferenceWriterFullyQualified8(t *testing.T) {
	ref := needReference(t)
	tree := []node{{Tag: jtag{Kind: "fq", Vendor: 0xFFF1, Profile: 1, Num: 0x10000}, K: "null"}}
	resp := ref.call(t, refRequest{Encode: [][]node{tree}})
	if resp.Encode[0].Error == "" {
		t.Fatalf("reference now writes 8-byte fully-qualified tags (%s): drop refCannotWrite", resp.Encode[0].Hex)
	}
	t.Logf("still broken upstream: %s", resp.Encode[0].Error)
}

// List members with profile tags are valid TLV but outside what the reference
// can express; this only checks that our own codec round-trips them.
func TestListProfileTagsRoundTrip(t *testing.T) {
	g := newGen(seed + 1)
	g.listProfileTags = true
	for i, tree := range g.trees(500) {
		b, err := tlv.Encode(tree)
		if err != nil {
			t.Fatalf("tree %d: %v", i, err)
		}
		got, err := tlv.Decode(b)
		if err != nil {
			t.Fatalf("tree %d: %v on %s", i, err, hex.EncodeToString(b))
		}
		if d := diff("", canonical(toNodes(tree)), toNodes(got)); len(d) > 0 {
			t.Fatalf("tree %d: %v", i, d)
		}
	}
}

// The generator must produce what it claims, or the contract proves little.
func TestGeneratorCoverage(t *testing.T) {
	seen := map[string]int{}
	widths := map[string]bool{}
	for _, tree := range newGen(seed).trees(trees) {
		walk(tree, func(v tlv.Value) bool {
			n := toNode(v)
			seen[n.K]++
			seen["tag:"+n.Tag.Kind]++
			switch {
			case v.Kind == tlv.KindInt && v.Int < -1<<31:
				widths["int64"] = true
			case v.Kind == tlv.KindUint && v.Uint > 1<<32:
				widths["uint64"] = true
			case v.Kind == tlv.KindString && len(v.Str) > 65535:
				widths["str32"] = true
			case v.Kind == tlv.KindBytes && len(v.Bytes) > 255:
				widths["bytes16"] = true
			}
			if v.Tag.Number > 0xFFFF {
				widths["tag32:"+toTag(v.Tag).Kind] = true
			}
			return false
		})
	}
	for _, k := range []string{"int", "uint", "bool", "f32", "f64", "str", "bytes", "null", "struct", "array", "list",
		"tag:anon", "tag:ctx", "tag:common", "tag:implicit", "tag:fq"} {
		if seen[k] == 0 {
			t.Errorf("generator never produced %s", k)
		}
	}
	for _, k := range []string{"int64", "uint64", "str32", "bytes16", "tag32:common", "tag32:implicit", "tag32:fq"} {
		if !widths[k] {
			t.Errorf("generator never produced %s", k)
		}
	}
	t.Logf("%v", seen)
}
