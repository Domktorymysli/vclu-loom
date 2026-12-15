package tlv

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// Copy re-encodes an element minimally under a new tag and leaves the reader after it.
func TestCopy(t *testing.T) {
	src := NewWriter()
	src.StartStruct(Anonymous())
	src.StartStruct(Context(2))
	src.Int(Context(0), -5)
	src.Uint(Context(1), 70000)
	src.Bool(Context(2), true)
	src.Float32(Context(3), 1.5)
	src.Float64(Context(4), 2.5)
	src.String(Context(5), "żółw")
	src.OctetString(Context(6), []byte{1, 2})
	src.Null(Context(7))
	src.StartArray(Context(8))
	src.Uint(Anonymous(), 1)
	src.End()
	src.StartList(Context(9))
	src.Uint(ImplicitProfile(70000), 1)
	src.End()
	src.End()
	src.Uint(Context(3), 9)
	src.End()
	b, err := src.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	r := NewReader(b)
	if r.Next() != nil || r.Enter() != nil || r.Next() != nil {
		t.Fatal("setup")
	}
	w := NewWriter()
	if err := w.Copy(Anonymous(), r); err != nil {
		t.Fatal(err)
	}
	if err := r.Next(); err != nil || r.Tag() != Context(3) {
		t.Fatalf("reader not after the copied element: %v %v", err, r.Tag())
	}
	got, err := w.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	// The inner struct as written, with an anonymous tag: drop the outer 0x15, the
	// context tag byte and the trailing outer field and end.
	want := append([]byte{0x15}, b[3:len(b)-4]...)
	if !bytes.Equal(got, want) {
		t.Fatalf("got %x want %x", got, want)
	}
}

// A non-minimal source is re-encoded minimally; a truncated one fails without panicking.
func TestCopyNonMinimalAndTruncated(t *testing.T) {
	r := NewReader([]byte{0x07, 1, 0, 0, 0, 0, 0, 0, 0}) // uint64 1
	_ = r.Next()
	w := NewWriter()
	if err := w.Copy(Anonymous(), r); err != nil {
		t.Fatal(err)
	}
	if b, _ := w.Bytes(); !bytes.Equal(b, []byte{0x04, 1}) {
		t.Fatalf("%x", b)
	}
	r = NewReader([]byte{0x15, 0x24, 0x01})
	_ = r.Next()
	if err := NewWriter().Copy(Anonymous(), r); err == nil {
		t.Fatal("truncated struct copied")
	}
}

// Whatever decodes copies to the same values; nothing panics.
func FuzzCopy(f *testing.F) {
	for _, v := range specVectors {
		b, _ := hex.DecodeString(v.hex)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		vals, decErr := Decode(b)
		r := NewReader(b)
		w := NewWriter()
		for {
			if err := r.Next(); err != nil {
				break
			}
			if err := w.Copy(r.Tag(), r); err != nil {
				return
			}
		}
		out, err := w.Bytes()
		if err != nil || decErr != nil {
			return
		}
		again, err := Decode(out)
		if err != nil || !equalValues(vals, again) {
			t.Fatalf("copy changed values: %v\n%s\n%s", err, dump(vals), dump(again))
		}
	})
}
