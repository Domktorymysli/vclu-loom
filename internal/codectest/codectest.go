// Package codectest is the generic round-trip and fuzz harness for the TLV
// code loomgen generates. Each generated package calls it from a generated test.
package codectest

import (
	"bytes"
	"testing"

	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Codec is a generated struct.
type Codec interface {
	EncodeTLV(w *tlv.Writer, t tlv.Tag) error
	DecodeTLV(r *tlv.Reader) error
}

// Type names a generated struct and makes zero values of it.
type Type struct {
	Name string
	New  func() Codec
}

func encode(v Codec) ([]byte, error) {
	w := tlv.NewWriter()
	if err := v.EncodeTLV(w, tlv.Anonymous()); err != nil {
		return nil, err
	}
	return w.Bytes()
}

func decode(b []byte, v Codec) error {
	r := tlv.NewReader(b)
	if err := r.Next(); err != nil {
		return err
	}
	return v.DecodeTLV(r)
}

// stable checks that a decoded value re-encodes to bytes that decode to the
// same encoding again, and that the value does not alias in.
func stable(in []byte, v Codec, fresh func() Codec) (string, bool) {
	out, err := encode(v)
	if err != nil {
		return "re-encode: " + err.Error(), false
	}
	for i := range in {
		in[i] ^= 0xFF
	}
	again, err := encode(v)
	if err != nil || !bytes.Equal(out, again) {
		return "value aliases its input", false
	}
	v2 := fresh()
	if err := decode(out, v2); err != nil {
		return "decode of own encoding: " + err.Error(), false
	}
	out2, err := encode(v2)
	if err != nil || !bytes.Equal(out, out2) {
		return "encoding not stable", false
	}
	return "", true
}

// RoundTrip encodes the zero value of every type and decodes it back.
func RoundTrip(t *testing.T, types []Type) {
	t.Helper()
	for _, ty := range types {
		b, err := encode(ty.New())
		if err != nil {
			t.Errorf("%s: encode zero value: %v", ty.Name, err)
			continue
		}
		v := ty.New()
		if err := decode(b, v); err != nil {
			t.Errorf("%s: decode zero value: %v", ty.Name, err)
			continue
		}
		if msg, ok := stable(bytes.Clone(b), v, ty.New); !ok {
			t.Errorf("%s: %s", ty.Name, msg)
		}
		// Unknown members, including containers and non-context tags, are skipped (spec 7.4.1).
		ext := append(bytes.Clone(b[:len(b)-1]),
			0x24, 0xF0, 0x01, // context 240 = 1
			0x35, 0xF1, 0x24, 0x00, 0x02, 0x18, // context 241 = {0 = 2}
			0xC4, 0xF1, 0xFF, 0x00, 0x00, 0x01, 0x00, 0x03, // fully qualified 0xFFF1:0:1 = 3 (spec 10.3.10)
			0x18)
		v = ty.New()
		if err := decode(ext, v); err != nil {
			t.Errorf("%s: unknown members: %v", ty.Name, err)
		} else if got, _ := encode(v); !bytes.Equal(got, b) {
			t.Errorf("%s: unknown members changed the value", ty.Name)
		}
		// Not a structure.
		if err := decode([]byte{0x04, 0x01}, ty.New()); err == nil {
			t.Errorf("%s: decoded a uint as a struct", ty.Name)
		}
	}
}

// Fuzz feeds arbitrary bytes to the decoders. The first byte picks the type.
// A decode may fail but never panic; a value it accepts must re-encode stably.
func Fuzz(f *testing.F, types []Type) {
	for i, ty := range types {
		if b, err := encode(ty.New()); err == nil {
			f.Add(append([]byte{byte(i)}, b...))
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) == 0 || len(types) == 0 {
			return
		}
		ty := types[int(data[0])%len(types)]
		in := bytes.Clone(data[1:])
		v := ty.New()
		if err := decode(in, v); err != nil {
			return
		}
		if msg, ok := stable(in, v, ty.New); !ok {
			t.Fatalf("%s: %s (input % x)", ty.Name, msg, data[1:])
		}
	})
}
