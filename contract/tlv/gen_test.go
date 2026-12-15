package tlvcontract

import (
	"math"
	"math/rand/v2"
	"strings"

	"github.com/Domktorymysli/vclu-loom/tlv"
)

// gen builds random valid TLV trees from a fixed seed.
type gen struct {
	r *rand.Rand
	// listProfileTags allows profile tags on list members; the reference cannot
	// handle them (TLVList takes int tags only), so the contract leaves it off.
	listProfileTags bool
}

func newGen(seed uint64) *gen { return &gen{r: rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))} }

func (g *gen) trees(n int) [][]tlv.Value {
	out := make([][]tlv.Value, n)
	for i := range out {
		top := make([]tlv.Value, 1+g.r.IntN(3))
		for j := range top {
			top[j] = g.value(g.topTag(), 0)
		}
		out[i] = top
	}
	return out
}

var intEdges = []int64{
	0, 1, -1, math.MinInt8, math.MaxInt8, math.MinInt8 - 1, math.MaxInt8 + 1,
	math.MinInt16, math.MaxInt16, math.MinInt16 - 1, math.MaxInt16 + 1,
	math.MinInt32, math.MaxInt32, math.MinInt32 - 1, math.MaxInt32 + 1,
	math.MinInt64, math.MaxInt64,
}

var uintEdges = []uint64{
	0, 1, math.MaxUint8, math.MaxUint8 + 1, math.MaxUint16, math.MaxUint16 + 1,
	math.MaxUint32, math.MaxUint32 + 1, math.MaxUint64,
}

var f64Edges = []float64{
	0, math.Copysign(0, -1), 1.5, -2.25, math.NaN(), math.Inf(1), math.Inf(-1),
	math.MaxFloat64, math.SmallestNonzeroFloat64, -math.MaxFloat64,
}

var f32Edges = []float32{
	0, float32(math.Copysign(0, -1)), 1.5, float32(math.NaN()), float32(math.Inf(1)), float32(math.Inf(-1)),
	math.MaxFloat32, math.SmallestNonzeroFloat32,
}

// Runes of every UTF-8 length: 1, 2, 3 and 4 bytes.
var runes = []rune("aZ09 ~\x00\x7fąłżéßЖ€中文😀𝄞\U0010FFFF")

func (g *gen) int() int64 {
	if g.r.IntN(3) == 0 {
		return intEdges[g.r.IntN(len(intEdges))]
	}
	bits := []uint{8, 16, 32, 64}[g.r.IntN(4)]
	return int64(g.r.Uint64()) >> (64 - bits)
}

func (g *gen) uint() uint64 {
	if g.r.IntN(3) == 0 {
		return uintEdges[g.r.IntN(len(uintEdges))]
	}
	bits := []uint{8, 16, 32, 64}[g.r.IntN(4)]
	return g.r.Uint64() >> (64 - bits)
}

// size picks a length, sometimes at a length-field boundary.
func (g *gen) size() int {
	if g.r.IntN(150) == 0 {
		return []int{255, 256, 65535, 65536}[g.r.IntN(4)]
	}
	return g.r.IntN(40)
}

func (g *gen) str() string {
	n := g.size()
	var b strings.Builder
	for b.Len() < n {
		b.WriteRune(runes[g.r.IntN(len(runes))])
	}
	// Writers must not send a terminating NUL (spec A.11.2); a NUL inside stays.
	if s := b.String(); strings.HasSuffix(s, "\x00") {
		return s + "a"
	}
	return b.String()
}

func (g *gen) octets() []byte {
	b := make([]byte, g.size())
	for i := range b {
		b[i] = byte(g.r.UintN(256))
	}
	return b
}

func (g *gen) value(t tlv.Tag, depth int) tlv.Value {
	v := tlv.Value{Tag: t}
	pick := g.r.IntN(12)
	if depth >= 5 && pick >= 9 {
		pick = g.r.IntN(9)
	}
	switch pick {
	case 0:
		v.Kind, v.Int = tlv.KindInt, g.int()
	case 1:
		v.Kind, v.Uint = tlv.KindUint, g.uint()
	case 2:
		v.Kind, v.Bool = tlv.KindBool, g.r.IntN(2) == 1
	case 3:
		v.Kind, v.Float32 = tlv.KindFloat, true
		f := math.Float32frombits(g.r.Uint32())
		if g.r.IntN(2) == 0 {
			f = f32Edges[g.r.IntN(len(f32Edges))]
		}
		v.Float = float64(f)
	case 4:
		v.Kind, v.Float = tlv.KindFloat, math.Float64frombits(g.r.Uint64())
		if g.r.IntN(2) == 0 {
			v.Float = f64Edges[g.r.IntN(len(f64Edges))]
		}
	case 5:
		v.Kind, v.Str = tlv.KindString, g.str()
	case 6:
		v.Kind, v.Bytes = tlv.KindBytes, g.octets()
	case 7, 8:
		v.Kind = tlv.KindNull
	case 9:
		v.Kind = tlv.KindStruct
		seen := map[jtag]bool{}
		for range g.r.IntN(7) {
			ct := g.memberTag(true)
			if seen[commonTag(toTag(ct))] {
				continue
			}
			seen[commonTag(toTag(ct))] = true
			v.Children = append(v.Children, g.value(ct, depth+1))
		}
	case 10:
		v.Kind = tlv.KindArray
		for range g.r.IntN(7) {
			v.Children = append(v.Children, g.value(tlv.Anonymous(), depth+1))
		}
	default:
		v.Kind = tlv.KindList
		for range g.r.IntN(7) {
			var ct tlv.Tag
			switch {
			case g.r.IntN(2) == 0:
				ct = tlv.Anonymous()
			case g.listProfileTags:
				ct = g.memberTag(false)
			default:
				ct = tlv.Context(uint8(g.r.UintN(256)))
			}
			v.Children = append(v.Children, g.value(ct, depth+1))
		}
	}
	return v
}

func (g *gen) tagNum() uint32 {
	if g.r.IntN(4) == 0 {
		return []uint32{0, math.MaxUint16, math.MaxUint16 + 1, math.MaxUint32}[g.r.IntN(4)]
	}
	if g.r.IntN(2) == 0 {
		return uint32(g.r.UintN(math.MaxUint16 + 1))
	}
	return g.r.Uint32()
}

func (g *gen) profileTag() tlv.Tag {
	switch g.r.IntN(3) {
	case 0:
		return tlv.CommonProfile(g.tagNum())
	case 1:
		return tlv.ImplicitProfile(g.tagNum())
	}
	vendor, profile := uint16(g.r.UintN(65536)), uint16(g.r.UintN(65536))
	if g.r.IntN(10) == 0 {
		vendor, profile = 0, 0
	}
	num := g.tagNum()
	if num > math.MaxUint16 && g.r.IntN(4) > 0 {
		num &= math.MaxUint16 // the reference cannot write the 8-byte form; keep most for (b)
	}
	return tlv.FullyQualified(vendor, profile, num)
}

func (g *gen) topTag() tlv.Tag {
	if g.r.IntN(2) == 0 {
		return tlv.Anonymous()
	}
	return g.profileTag()
}

// memberTag returns a tag for a structure member (never anonymous).
func (g *gen) memberTag(contextMostly bool) tlv.Tag {
	if contextMostly && g.r.IntN(3) > 0 {
		return tlv.Context(uint8(g.r.UintN(256)))
	}
	return g.profileTag()
}

// commonTag maps the fully-qualified form of a common-profile tag (vendor 0,
// profile 0) to the short common form; connectedhomeip treats them as one tag.
func commonTag(t jtag) jtag {
	if t.Kind == "fq" && t.Vendor == 0 && t.Profile == 0 {
		return jtag{Kind: "common", Num: t.Num}
	}
	return t
}

// canonical maps fully-qualified tags of vendor 0, profile 0 to the common
// form, which both codecs write and read back.
func canonical(want []node) []node {
	out := make([]node, len(want))
	for i, n := range want {
		n.Tag = commonTag(n.Tag)
		n.C = canonical(n.C)
		out[i] = n
	}
	return out
}

func walk(vs []tlv.Value, f func(tlv.Value) bool) bool {
	for _, v := range vs {
		if f(v) || walk(v.Children, f) {
			return true
		}
	}
	return false
}

// refCannotWrite names a known reference writer limitation the tree hits.
func refCannotWrite(tree []tlv.Value) string {
	if walk(tree, func(v tlv.Value) bool {
		t := v.Tag
		return t.Kind == tlv.TagFullyQualified && t.Number > math.MaxUint16 && (t.Vendor != 0 || t.Profile != 0)
	}) {
		return "reference writer fails on 8-byte fully-qualified tags"
	}
	return ""
}
