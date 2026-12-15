package tlv

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Value is a decoded element tree, for debugging, tests and generic payloads.
// Generated cluster code uses Reader and Writer directly.
type Value struct {
	Tag      Tag
	Kind     Kind
	Int      int64
	Uint     uint64
	Bool     bool
	Float    float64
	Float32  bool
	Str      string
	Bytes    []byte
	Children []Value
}

// MaxDecodeElements caps Decode; a Value costs far more memory than its encoding.
const MaxDecodeElements = 1 << 16

// Decode reads every top-level element of b into a tree. It is meant for
// debugging, tests and small payloads; protocol code walks a Reader instead.
func Decode(b []byte) ([]Value, error) {
	r := NewReader(b)
	budget := MaxDecodeElements
	return decodeLevel(r, &budget)
}

func decodeLevel(r *Reader, budget *int) ([]Value, error) {
	var out []Value
	for {
		err := r.Next()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		if *budget--; *budget < 0 {
			return nil, ErrTooLarge
		}
		v := Value{Tag: r.Tag(), Kind: r.Kind()}
		switch v.Kind {
		case KindInt:
			v.Int, _ = r.Int()
		case KindUint:
			v.Uint, _ = r.Uint()
		case KindBool:
			v.Bool, _ = r.Bool()
		case KindFloat:
			v.Float, _ = r.Float()
			v.Float32 = r.IsFloat32()
		case KindString:
			if v.Str, err = r.String(); err != nil {
				return nil, err
			}
		case KindBytes:
			b, _ := r.OctetString()
			v.Bytes = bytes.Clone(b)
		case KindStruct, KindArray, KindList:
			if err := r.Enter(); err != nil {
				return nil, err
			}
			if v.Children, err = decodeLevel(r, budget); err != nil {
				return nil, err
			}
			if err := r.Exit(); err != nil {
				return nil, err
			}
		}
		out = append(out, v)
	}
}

// Encode writes values with the smallest widths.
func Encode(values []Value) ([]byte, error) {
	w := NewWriter()
	for _, v := range values {
		if err := v.write(w); err != nil {
			return nil, err
		}
	}
	return w.Bytes()
}

func (v Value) write(w *Writer) error {
	switch v.Kind {
	case KindInt:
		w.Int(v.Tag, v.Int)
	case KindUint:
		w.Uint(v.Tag, v.Uint)
	case KindBool:
		w.Bool(v.Tag, v.Bool)
	case KindFloat:
		if v.Float32 {
			w.Float32(v.Tag, float32(v.Float))
		} else {
			w.Float64(v.Tag, v.Float)
		}
	case KindString:
		w.String(v.Tag, v.Str)
	case KindBytes:
		w.OctetString(v.Tag, v.Bytes)
	case KindNull:
		w.Null(v.Tag)
	case KindStruct, KindArray, KindList:
		switch v.Kind {
		case KindStruct:
			w.StartStruct(v.Tag)
		case KindArray:
			w.StartArray(v.Tag)
		default:
			w.StartList(v.Tag)
		}
		for _, c := range v.Children {
			if err := c.write(w); err != nil {
				return err
			}
		}
		w.End()
	default:
		return ErrType
	}
	return nil
}

// String formats the value in the notation of spec Appendix A, roughly.
func (v Value) String() string {
	var b strings.Builder
	v.format(&b)
	return b.String()
}

func (v Value) format(b *strings.Builder) {
	if v.Tag.Kind != TagAnonymous {
		fmt.Fprintf(b, "%s = ", v.Tag)
	}
	switch v.Kind {
	case KindInt:
		fmt.Fprintf(b, "%d", v.Int)
	case KindUint:
		fmt.Fprintf(b, "%dU", v.Uint)
	case KindBool:
		fmt.Fprintf(b, "%t", v.Bool)
	case KindFloat:
		fmt.Fprintf(b, "%g", v.Float)
	case KindString:
		fmt.Fprintf(b, "%q", v.Str)
	case KindBytes:
		fmt.Fprintf(b, "hex:%x", v.Bytes)
	case KindNull:
		b.WriteString("null")
	case KindStruct, KindArray, KindList:
		open, end := "{", "}"
		switch v.Kind {
		case KindArray:
			open, end = "[", "]"
		case KindList:
			open, end = "[[", "]]"
		}
		b.WriteString(open)
		for i, c := range v.Children {
			if i > 0 {
				b.WriteString(", ")
			}
			c.format(b)
		}
		b.WriteString(end)
	}
}
