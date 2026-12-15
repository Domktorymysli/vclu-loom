package main

import (
	"bytes"
	"fmt"
	"go/format"
	"go/token"
	"strconv"
	"strings"
	"text/template"
	"unicode"
)

type cluster struct {
	Source     string
	SpecTag    string
	Package    string
	Name       string
	ID         uint32
	Revision   int
	Features   []constant
	Attributes []attribute
	AttrConsts []constant
	Commands   []constant
	CmdMeta    []command
	Events     []constant
	EventMeta  []event
	Enums      []typedef
	Bitmaps    []typedef
	Structs    []structdef
}

type constant struct {
	Name    string
	Value   string
	Comment string
}

type typedef struct {
	Name   string
	Base   string
	Consts []constant
}

type structdef struct {
	Name    string
	Comment string
	Fields  []field
}

type field struct {
	Name      string
	ID        uint32 // context tag (spec 10.3.10)
	GoType    string
	Comment   string
	Mandatory bool
	Bit       int    // position in the decoder's presence mask
	Enc, Dec  string // generated statements
}

type command struct {
	ID          string
	Name        string
	Direction   string
	Response    string
	Access      string
	Conformance string
}

type event struct {
	ID          string
	Name        string
	Priority    string
	Access      string
	Conformance string
}

type attribute struct {
	ID          string
	Name        string
	Type        string
	Access      string
	Quality     string
	Conformance string
	Default     string
}

// build turns a parsed XML cluster into template data and checks for name clashes.
func build(x *xCluster, source, specTag string) (*cluster, error) {
	if len(x.ClusterIDs) != 1 {
		return nil, fmt.Errorf("%s: want one clusterId, got %d (derived clusters not supported)", source, len(x.ClusterIDs))
	}
	cid := x.ClusterIDs[0]
	id, err := parseNum(cid.ID)
	if err != nil {
		return nil, fmt.Errorf("%s: cluster id: %w", source, err)
	}
	rev, err := strconv.Atoi(x.Revision)
	if err != nil {
		return nil, fmt.Errorf("%s: revision: %w", source, err)
	}
	c := &cluster{
		Source:   source,
		SpecTag:  specTag,
		Package:  packageName(cid.Name),
		Name:     cid.Name,
		ID:       uint32(id),
		Revision: rev,
	}
	types, err := localTypes(x)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}

	for _, f := range x.Features {
		c.Features = append(c.Features, constant{
			Name:    "Feature" + ident(f.Name),
			Value:   "1 << " + f.Bit,
			Comment: f.Code + ", conformance " + conformance(f.Rest), // XML summaries are CSA text: not copied
		})
	}

	seenAttr := map[string]string{}
	attrByID := map[string]string{}
	for _, a := range x.Attributes {
		aid, err := hex4(a.ID)
		if err != nil {
			return nil, fmt.Errorf("%s: attribute %s: %w", source, a.Name, err)
		}
		if prev, ok := attrByID[aid]; ok && prev != a.Name {
			return nil, fmt.Errorf("%s: attributes %s and %s share id %s", source, prev, a.Name, aid)
		}
		attrByID[aid] = a.Name
		typ := a.Type
		if a.Entry != nil {
			typ += "[" + a.Entry.Type + "]"
		}
		conf := conformance(a.Rest)
		c.Attributes = append(c.Attributes, attribute{
			ID: aid, Name: a.Name, Type: typ,
			Access: rawAttrs(a.Access), Quality: rawAttrs(a.Quality),
			Conformance: conf, Default: a.Default,
		})
		// The XML may list one attribute twice with different conformance (LevelControl MinLevel).
		if prev, ok := seenAttr[a.Name]; ok {
			if prev != a.ID {
				return nil, fmt.Errorf("%s: attribute %s has ids %s and %s", source, a.Name, prev, a.ID)
			}
			continue
		}
		seenAttr[a.Name] = a.ID
		comment := typ
		if conf == "D" {
			comment = "Deprecated: reserved by the spec."
		}
		c.AttrConsts = append(c.AttrConsts, constant{Name: "Attribute" + ident(a.Name), Value: aid, Comment: comment})
	}

	// Requests and responses have separate id spaces.
	cmdByID := map[string]string{}
	cmdFields := map[string][]xField{}
	for _, cmd := range x.Commands {
		cmdFields[cmd.Name] = cmd.Fields
	}
	for _, cmd := range x.Commands {
		cid, err := hex2(cmd.ID)
		if err != nil {
			return nil, fmt.Errorf("%s: command %s: %w", source, cmd.Name, err)
		}
		key := cmd.Direction + cid
		if prev, ok := cmdByID[key]; ok {
			return nil, fmt.Errorf("%s: commands %s and %s share id %s", source, prev, cmd.Name, cid)
		}
		cmdByID[key] = cmd.Name
		c.Commands = append(c.Commands, constant{
			Name:    "Command" + ident(cmd.Name),
			Value:   cid,
			Comment: cmd.Direction + ", conformance " + conformance(cmd.Rest),
		})
		c.CmdMeta = append(c.CmdMeta, command{ID: cid, Name: cmd.Name, Direction: cmd.Direction,
			Response: cmd.Response, Access: rawAttrs(cmd.Access), Conformance: conformance(cmd.Rest)})
		fields, comment := cmd.Fields, "Fields of the "+cmd.Name+" command."
		// Level Control *WithOnOff commands have no fields in the XML; the
		// cluster spec gives them the fields of the command without OnOff.
		if base, ok := cmdFields[strings.TrimSuffix(cmd.Name, "WithOnOff")]; ok && len(fields) == 0 && base != nil && strings.HasSuffix(cmd.Name, "WithOnOff") {
			fields = base
			comment += " The XML lists none; fields of " + strings.TrimSuffix(cmd.Name, "WithOnOff") + "."
		}
		sd, err := structFrom(commandType(cmd), comment, fields, false, types)
		if err != nil {
			return nil, fmt.Errorf("%s: command %s: %w", source, cmd.Name, err)
		}
		c.Structs = append(c.Structs, sd)
	}

	evByID := map[string]string{}
	for _, ev := range x.Events {
		eid, err := hex2(ev.ID)
		if err != nil {
			return nil, fmt.Errorf("%s: event %s: %w", source, ev.Name, err)
		}
		if prev, ok := evByID[eid]; ok {
			return nil, fmt.Errorf("%s: events %s and %s share id %s", source, prev, ev.Name, eid)
		}
		evByID[eid] = ev.Name
		conf := conformance(ev.Rest)
		c.Events = append(c.Events, constant{Name: "Event" + ident(ev.Name), Value: eid,
			Comment: ev.Priority + ", conformance " + conf})
		c.EventMeta = append(c.EventMeta, event{ID: eid, Name: ev.Name, Priority: ev.Priority,
			Access: rawAttrs(ev.Access), Conformance: conf})
		// A fabric-sensitive event carries the global FabricIndex field (7.14.4).
		sensitive := ev.Access != nil && ev.Access.attr("fabricSensitive") == "true"
		sd, err := structFrom(ident(ev.Name)+"Event", "Fields of the "+ev.Name+" event.", ev.Fields, sensitive, types)
		if err != nil {
			return nil, fmt.Errorf("%s: event %s: %w", source, ev.Name, err)
		}
		if sensitive {
			sd.Comment = "Fields of the " + ev.Name + " event; fabric-sensitive, FabricIndex is the global field 0xFE (spec 7.14.4)."
		}
		c.Structs = append(c.Structs, sd)
	}

	enumPrefix := map[string]bool{}
	for _, e := range x.Enums {
		td := typedef{Name: ident(e.Name), Base: fmt.Sprintf("uint%d", types[e.Name].Bits)}
		prefix := strings.TrimSuffix(td.Name, "Enum")
		enumPrefix[prefix] = true
		for _, it := range e.Items {
			if it.Name == "ReservedForFutureUse" {
				continue // placeholders, repeated under one name (NodeOperationalCertStatusEnum 7 and 8)
			}
			v, err := parseNum(it.Value)
			if err != nil {
				return nil, fmt.Errorf("%s: enum %s: %w", source, e.Name, err)
			}
			td.Consts = append(td.Consts, constant{Name: prefix + ident(it.Name), Value: strconv.FormatUint(v, 10)})
		}
		c.Enums = append(c.Enums, td)
	}

	for _, b := range x.Bitmaps {
		td := typedef{Name: ident(b.Name), Base: fmt.Sprintf("uint%d", types[b.Name].Bits)}
		prefix := strings.TrimSuffix(td.Name, "Bitmap")
		if enumPrefix[prefix] { // SimpleEnum and SimpleBitmap both define ValueA
			prefix = td.Name
		}
		for _, f := range b.Fields {
			lo, hi, err := bitRange(f.Bit, f.From, f.To)
			if err != nil {
				return nil, fmt.Errorf("%s: bitmap %s.%s: %w", source, b.Name, f.Name, err)
			}
			mask := (uint64(1)<<(hi-lo+1) - 1) << lo
			comment := ""
			if hi > lo {
				comment = fmt.Sprintf("Bits %d-%d (mask)", lo, hi)
			}
			td.Consts = append(td.Consts, constant{Name: prefix + ident(f.Name), Value: fmt.Sprintf("0x%X", mask), Comment: comment})
		}
		c.Bitmaps = append(c.Bitmaps, td)
	}

	for _, s := range x.Structs {
		scoped := s.Access != nil && s.Access.attr("fabricScoped") == "true"
		sd, err := structFrom(ident(s.Name), "", s.Fields, scoped, types)
		if err != nil {
			return nil, fmt.Errorf("%s: struct %s: %w", source, s.Name, err)
		}
		c.Structs = append(c.Structs, sd)
	}
	return c, checkNames(c)
}

func checkNames(c *cluster) error {
	seen := map[string]bool{"ID": true, "Name": true, "Revision": true, "Feature": true,
		"AttributeID": true, "CommandID": true, "AttributeMeta": true, "Attributes": true,
		"CommandMeta": true, "Commands": true, "EventID": true, "EventMeta": true, "Events": true}
	add := func(n string) error {
		if seen[n] {
			return fmt.Errorf("%s: duplicate Go identifier %s", c.Source, n)
		}
		seen[n] = true
		return nil
	}
	for _, list := range [][]constant{c.Features, c.AttrConsts, c.Commands, c.Events} {
		for _, k := range list {
			if err := add(k.Name); err != nil {
				return err
			}
		}
	}
	for _, td := range append(append([]typedef{}, c.Enums...), c.Bitmaps...) {
		if err := add(td.Name); err != nil {
			return err
		}
		for _, k := range td.Consts {
			if err := add(k.Name); err != nil {
				return err
			}
		}
	}
	for _, s := range c.Structs {
		if err := add(s.Name); err != nil {
			return err
		}
	}
	return nil
}

func render(c *cluster) ([]byte, error) {
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, c); err != nil {
		return nil, err
	}
	out, err := format.Source(buf.Bytes())
	if err != nil {
		return nil, fmt.Errorf("gofmt %s: %w\n%s", c.Package, err, buf.Bytes())
	}
	return out, nil
}

func parseNum(s string) (uint64, error) { return strconv.ParseUint(s, 0, 64) }

func hex4(s string) (string, error) { v, err := parseNum(s); return fmt.Sprintf("0x%04X", v), err }
func hex2(s string) (string, error) { v, err := parseNum(s); return fmt.Sprintf("0x%02X", v), err }

func bitRange(bit, from, to string) (lo, hi uint64, err error) {
	if bit != "" {
		lo, err = parseNum(bit)
		return lo, lo, err
	}
	if lo, err = parseNum(from); err != nil {
		return
	}
	hi, err = parseNum(to)
	return
}

// packageName: "On/Off" -> "onoff"; a Go keyword gets a "cluster" suffix ("Switch" -> "switchcluster").
func packageName(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	if token.IsKeyword(b.String()) {
		b.WriteString("cluster")
	}
	return b.String()
}

// ident makes an exported Go identifier from a spec name.
func ident(s string) string {
	var b strings.Builder
	up := true
	for _, r := range s {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			up = true
			continue
		}
		if up {
			r = unicode.ToUpper(r)
			up = false
		}
		b.WriteRune(r)
	}
	out := b.String()
	if out == "" || unicode.IsDigit(rune(out[0])) {
		out = "X" + out
	}
	return out
}

var tmpl = template.Must(template.New("cluster").Parse(`// Code generated by loomgen. DO NOT EDIT.
// Source: {{.Source}} (spec {{.SpecTag}}).

// Package {{.Package}} holds types for the {{.Name}} cluster ({{printf "0x%04X" .ID}}).
package {{.Package}}
{{if .Structs}}
import (
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/tlv"
)
{{end}}
const (
	ID       uint32 = {{printf "0x%04X" .ID}}
	Name            = {{printf "%q" .Name}}
	Revision        = {{.Revision}}
)

// Feature is a FeatureMap bit.
type Feature uint32
{{if .Features}}
const (
{{- range .Features}}
	{{.Name}} Feature = {{.Value}} // {{.Comment}}
{{- end}}
)
{{end}}
// AttributeID identifies an attribute of this cluster.
type AttributeID uint32

const (
{{- range .AttrConsts}}
	{{.Name}} AttributeID = {{.Value}} // {{.Comment}}
{{- end}}
)

// CommandID identifies a command of this cluster.
type CommandID uint32
{{if .Commands}}
const (
{{- range .Commands}}
	{{.Name}} CommandID = {{.Value}} // {{.Comment}}
{{- end}}
)
{{end}}
{{- if .Events}}
// EventID identifies an event of this cluster.
type EventID uint32

const (
{{- range .Events}}
	{{.Name}} EventID = {{.Value}} // {{.Comment}}
{{- end}}
)
{{end}}
{{- range .Enums}}
type {{.Name}} {{.Base}}

const (
{{- $t := .Name}}
{{- range .Consts}}
	{{.Name}} {{$t}} = {{.Value}}{{if .Comment}} // {{.Comment}}{{end}}
{{- end}}
)
{{end}}
{{- range .Bitmaps}}
type {{.Name}} {{.Base}}

const (
{{- $t := .Name}}
{{- range .Consts}}
	{{.Name}} {{$t}} = {{.Value}}{{if .Comment}} // {{.Comment}}{{end}}
{{- end}}
)
{{end}}
{{- range .Structs}}
{{if .Comment}}// {{.Comment}}
{{end}}type {{.Name}} struct {
{{- range .Fields}}
	{{.Name}} {{.GoType}} // {{.Comment}}
{{- end}}
}

// EncodeTLV writes s as a TLV structure with tag t; field IDs are context tags (spec 10.3.10).
func (s *{{.Name}}) EncodeTLV(w *tlv.Writer, t tlv.Tag) error {
	w.StartStruct(t)
{{range .Fields}}{{.Enc}}{{end}}	w.End()
	return w.Err()
}

// DecodeTLV reads the TLV structure r is positioned on. Unknown fields are
// skipped (spec 7.4.1); a missing mandatory field is an error.
func (s *{{.Name}}) DecodeTLV(r *tlv.Reader) error {
	*s = {{.Name}}{}
	if err := dm.EnterStruct(r); err != nil {
		return err
	}
{{- if .Fields}}
	var have uint64
{{- end}}
	for {
		id, ok, err := dm.NextField(r)
		if err != nil {
			return err
		}
		if !ok {
			break
		}
		switch id { // spec 10.3.10: field IDs are context tags
{{- range .Fields}}
		case {{.ID}}:
			{{.Dec}}			have |= 1 << {{.Bit}}
{{- end}}
		}
	}
{{- range .Fields}}{{if .Mandatory}}
	if have&(1<<{{.Bit}}) == 0 {
		return dm.Field({{printf "%q" .Name}}, dm.ErrMissing)
	}
{{- end}}{{end}}
	return nil
}
{{end}}
// AttributeMeta is the raw spec description of one attribute.
type AttributeMeta struct {
	ID          AttributeID
	Name        string
	Type        string
	Access      string
	Quality     string
	Conformance string
	Default     string
}

// Attributes lists attributes in spec order; one ID may appear twice with different conformance.
var Attributes = []AttributeMeta{
{{- range .Attributes}}
	{ {{.ID}}, {{printf "%q" .Name}}, {{printf "%q" .Type}}, {{printf "%q" .Access}}, {{printf "%q" .Quality}}, {{printf "%q" .Conformance}}, {{printf "%q" .Default}} },
{{- end}}
}
{{if .CmdMeta}}
// CommandMeta is the raw spec description of one command.
type CommandMeta struct {
	ID          CommandID
	Name        string
	Direction   string
	Response    string
	Access      string
	Conformance string
}

// Commands lists commands in spec order, requests and responses.
var Commands = []CommandMeta{
{{- range .CmdMeta}}
	{ {{.ID}}, {{printf "%q" .Name}}, {{printf "%q" .Direction}}, {{printf "%q" .Response}}, {{printf "%q" .Access}}, {{printf "%q" .Conformance}} },
{{- end}}
}
{{end}}
{{- if .EventMeta}}
// EventMeta is the raw spec description of one event.
type EventMeta struct {
	ID          EventID
	Name        string
	Priority    string
	Access      string
	Conformance string
}

// Events lists events in spec order.
var Events = []EventMeta{
{{- range .EventMeta}}
	{ {{.ID}}, {{printf "%q" .Name}}, {{printf "%q" .Priority}}, {{printf "%q" .Access}}, {{printf "%q" .Conformance}} },
{{- end}}
}
{{end}}`))

func renderTest(c *cluster) ([]byte, error) {
	var buf bytes.Buffer
	if err := testTmpl.Execute(&buf, c); err != nil {
		return nil, err
	}
	return format.Source(buf.Bytes())
}

var testTmpl = template.Must(template.New("test").Parse(`// Code generated by loomgen. DO NOT EDIT.

package {{.Package}}

import (
	"testing"

	"github.com/Domktorymysli/vclu-loom/internal/codectest"
)

var tlvTypes = []codectest.Type{
{{- range .Structs}}
	{Name: {{printf "%q" .Name}}, New: func() codectest.Codec { return new({{.Name}}) }},
{{- end}}
}

func TestTLVRoundTrip(t *testing.T) { codectest.RoundTrip(t, tlvTypes) }

func FuzzTLV(f *testing.F) { codectest.Fuzz(f, tlvTypes) }
`))
