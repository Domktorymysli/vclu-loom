package main

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/Domktorymysli/vclu-loom/dm"
)

// kindList extends dm.Kind for list fields (spec 10.3.8).
const kindList dm.Kind = 100

// ftype is a resolved field type.
type ftype struct {
	Go   string // Go type as written in the generated package
	Kind dm.Kind
	Bits int
	Elem *ftype // list entry
}

// fabricIndexID is the global FabricIndex field (spec 7.13, Table 96).
const fabricIndexID = 0xFE

// localTypes resolves the cluster's own enums, bitmaps and structs. The XML
// gives no width: enums are enum8 unless a value needs enum16 (spec 7.19.2.19),
// bitmaps take the smallest map width that holds their highest bit.
func localTypes(x *xCluster) (map[string]*ftype, error) {
	types := map[string]*ftype{}
	for _, e := range x.Enums {
		bits := 8
		for _, it := range e.Items {
			v, err := parseNum(it.Value)
			if err != nil {
				return nil, fmt.Errorf("enum %s: %w", e.Name, err)
			}
			if v > 0xFF {
				bits = 16
			}
		}
		types[e.Name] = &ftype{Go: ident(e.Name), Kind: dm.KindUint, Bits: bits}
	}
	for _, b := range x.Bitmaps {
		top := uint64(0)
		for _, f := range b.Fields {
			_, hi, err := bitRange(f.Bit, f.From, f.To)
			if err != nil {
				return nil, fmt.Errorf("bitmap %s.%s: %w", b.Name, f.Name, err)
			}
			top = max(top, hi)
		}
		bits := 8
		for top >= uint64(bits) {
			bits *= 2
		}
		if bits > 64 {
			return nil, fmt.Errorf("bitmap %s: bit %d", b.Name, top)
		}
		types[b.Name] = &ftype{Go: ident(b.Name), Kind: dm.KindUint, Bits: bits}
	}
	for _, s := range x.Structs {
		types[s.Name] = &ftype{Go: ident(s.Name), Kind: dm.KindStruct}
	}
	return types, nil
}

// resolve maps a field type to Go: cluster types first, then the data model's (spec 7.19).
func resolve(t string, entry *xEntry, types map[string]*ftype) (*ftype, error) {
	if t == "list" {
		if entry == nil {
			return nil, fmt.Errorf("list without entry type")
		}
		elem, err := resolve(entry.Type, nil, types)
		if err != nil {
			return nil, err
		}
		if elem.Kind == kindList {
			return nil, fmt.Errorf("list of lists") // spec 7.19.1.8
		}
		return &ftype{Go: "[]" + elem.Go, Kind: kindList, Elem: elem}, nil
	}
	if ft, ok := types[t]; ok {
		return ft, nil
	}
	st, ok := dm.SpecTypes[t]
	if !ok {
		return nil, fmt.Errorf("unknown type %q", t)
	}
	g := st.Go
	if unicode.IsUpper(rune(g[0])) {
		g = "dm." + g
	}
	return &ftype{Go: g, Kind: st.Kind, Bits: st.Bits}, nil
}

// commandType names the Go type of a command's fields.
func commandType(cmd xCommand) string {
	n := ident(cmd.Name)
	suffix := "Request"
	if cmd.Direction == "responseFromServer" {
		suffix = "Response"
	}
	if !strings.HasSuffix(n, suffix) {
		n += suffix
	}
	return n
}

// structFrom builds a struct with its TLV code. Only plain "M" conformance is
// mandatory on the wire; anything conditional is decoded as optional.
func structFrom(name, comment string, fs []xField, fabricScoped bool, types map[string]*ftype) (structdef, error) {
	sd := structdef{Name: name, Comment: comment}
	seen := map[uint64]bool{}
	for _, f := range fs {
		id, err := parseNum(f.ID)
		if err != nil || id >= fabricIndexID {
			return sd, fmt.Errorf("field %s: bad id %q", f.Name, f.ID)
		}
		if seen[id] {
			return sd, fmt.Errorf("field %s: duplicate id %d", f.Name, id)
		}
		seen[id] = true
		if f.Type == "" && conformance(f.Rest) == "X" {
			continue // a disallowed placeholder field has no type (KeySetReadAllIndices DoNotUse)
		}
		ft, err := resolve(f.Type, f.Entry, types)
		if err != nil {
			return sd, fmt.Errorf("field %s: %w", f.Name, err)
		}
		nullable := f.Quality != nil && f.Quality.attr("nullable") == "true"
		conf := conformance(f.Rest)
		comment := fmt.Sprintf("field %d, %s, conformance %s", id, f.Type, conf)
		if f.Entry != nil {
			comment = fmt.Sprintf("field %d, list[%s], conformance %s", id, f.Entry.Type, conf)
		}
		if nullable {
			comment += ", nullable"
		}
		if f.Access != nil && f.Access.attr("fabricSensitive") == "true" {
			comment += ", fabric-sensitive"
		}
		sd.Fields = append(sd.Fields, newField(ident(f.Name), uint32(id), ft, conf == "M", nullable, comment))
	}
	if fabricScoped {
		sd.Comment = "Fabric-scoped struct (spec 7.19.1.9). TODO(fabric): FabricIndex is always encoded; write form and fabric-sensitive filtering are not done."
		// TODO(fabric): FabricIndex is always encoded (the read form). Leaving it out on
		// write and request payloads, filling it from the accessing fabric and omitting
		// fabric-sensitive fields for other fabrics (spec 7.19.1.9, 7.6.5) belong to im/.
		ft := &ftype{Go: "dm.FabricIndex", Kind: dm.KindUint, Bits: 8}
		for _, f := range sd.Fields {
			if f.Name == "FabricIndex" {
				return sd, fmt.Errorf("field FabricIndex clashes with the global field")
			}
		}
		sd.Fields = append(sd.Fields, field{
			Name: "FabricIndex", ID: fabricIndexID, GoType: ft.Go,
			Comment: "global field 0xFE, fabric-idx (spec 7.13); not required on decode (spec 7.19.1.9)",
			Enc:     encValue(ft, "tlv.Context(0xFE)", "s.FabricIndex", "FabricIndex", false),
			Dec:     decInto(ft, "s.FabricIndex", "FabricIndex", false),
		})
	}
	if len(sd.Fields) > 64 {
		return sd, fmt.Errorf("%d fields, the decoder tracks 64", len(sd.Fields))
	}
	for i := range sd.Fields {
		sd.Fields[i].Bit = i
	}
	return sd, nil
}

func newField(name string, id uint32, ft *ftype, mandatory, nullable bool, comment string) field {
	optional := !mandatory
	goType := ft.Go
	if nullable {
		goType = "dm.Nullable[" + goType + "]"
	}
	if optional {
		goType = "dm.Optional[" + goType + "]"
	}
	tag := fmt.Sprintf("tlv.Context(%d)", id)
	val := "s." + name
	var enc, dec string
	switch {
	case optional && nullable:
		enc = "if o, ok := " + val + ".Get(); ok {\nif v, ok := o.Get(); ok {\n" + encValue(ft, tag, "v", name, true) +
			"} else {\nw.Null(" + tag + ")\n}\n}\n"
	case optional:
		enc = "if v, ok := " + val + ".Get(); ok {\n" + encValue(ft, tag, "v", name, false) + "}\n"
	case nullable:
		enc = "if v, ok := " + val + ".Get(); ok {\n" + encValue(ft, tag, "v", name, true) + "} else {\nw.Null(" + tag + ")\n}\n"
	default:
		enc = encValue(ft, tag, val, name, false)
	}
	switch {
	case nullable:
		some, null := "dm.NonNull(v)", "dm.Null["+ft.Go+"]()"
		if optional {
			some, null = "dm.Some("+some+")", "dm.Some("+null+")"
		}
		dec = "if dm.IsNull(r) {\n" + val + " = " + null + "\n} else {\nvar v " + ft.Go + "\n" + decInto(ft, "v", name, true) +
			val + " = " + some + "\n}\n"
	case optional:
		dec = "var v " + ft.Go + "\n" + decInto(ft, "v", name, false) + val + " = dm.Some(v)\n"
	default:
		dec = decInto(ft, val, name, false)
	}
	return field{Name: name, ID: id, GoType: goType, Comment: comment, Mandatory: mandatory, Enc: enc, Dec: dec}
}

// encValue writes val (of type ft) with the given tag.
func encValue(ft *ftype, tag, val, name string, nullable bool) string {
	fail := fmt.Sprintf("return dm.Field(%q, err)", name)
	switch ft.Kind {
	case dm.KindUint:
		return fmt.Sprintf("if err := dm.PutUint(w, %s, %s, %d, %t); err != nil {\n%s\n}\n", tag, val, ft.Bits, nullable, fail)
	case dm.KindInt:
		return fmt.Sprintf("if err := dm.PutInt(w, %s, %s, %d, %t); err != nil {\n%s\n}\n", tag, val, ft.Bits, nullable, fail)
	case dm.KindBool:
		return fmt.Sprintf("w.Bool(%s, %s)\n", tag, val)
	case dm.KindFloat32:
		return fmt.Sprintf("w.Float32(%s, %s)\n", tag, val)
	case dm.KindFloat64:
		return fmt.Sprintf("w.Float64(%s, %s)\n", tag, val)
	case dm.KindString:
		return fmt.Sprintf("w.String(%s, %s)\n", tag, val)
	case dm.KindBytes:
		return fmt.Sprintf("w.OctetString(%s, %s)\n", tag, val)
	case dm.KindStruct:
		return fmt.Sprintf("if err := %s.EncodeTLV(w, %s); err != nil {\n%s\n}\n", val, tag, fail)
	case kindList:
		return fmt.Sprintf("w.StartArray(%s)\nfor i := range %s {\n%s}\nw.End()\n", tag, val, encValue(ft.Elem, "tlv.Anonymous()", val+"[i]", name, false))
	}
	panic("loomgen: kind")
}

// decInto reads the current element into dst (an addressable value of type ft).
func decInto(ft *ftype, dst, name string, nullable bool) string {
	fail := fmt.Sprintf("return dm.Field(%q, err)", name)
	get := func(call string) string {
		return fmt.Sprintf("if %s, err = %s; err != nil {\n%s\n}\n", dst, call, fail)
	}
	switch ft.Kind {
	case dm.KindUint:
		return get(fmt.Sprintf("dm.GetUint[%s](r, %d, %t)", ft.Go, ft.Bits, nullable))
	case dm.KindInt:
		return get(fmt.Sprintf("dm.GetInt[%s](r, %d, %t)", ft.Go, ft.Bits, nullable))
	case dm.KindBool:
		return get("r.Bool()")
	case dm.KindFloat32:
		return get("dm.GetFloat32(r)")
	case dm.KindFloat64:
		return get("dm.GetFloat64(r)")
	case dm.KindString:
		return get("dm.GetString(r)")
	case dm.KindBytes:
		return get("dm.GetBytes(r)")
	case dm.KindStruct:
		return fmt.Sprintf("if err = %s.DecodeTLV(r); err != nil {\n%s\n}\n", dst, fail)
	case kindList:
		return fmt.Sprintf("if err = dm.EnterArray(r); err != nil {\n%[1]s\n}\n%[2]s = nil\nfor {\nmore, err := dm.NextElem(r)\nif err != nil {\n%[1]s\n}\nif !more {\nbreak\n}\nvar e %[3]s\n%[4]s%[2]s = append(%[2]s, e)\n}\n",
			fail, dst, ft.Elem.Go, decInto(ft.Elem, "e", name, false))
	}
	panic("loomgen: kind")
}
