package tlv

// Ports of src/controller/python/tests/test_tlv.py from connectedhomeip at
// commit 3e201930b3019c69194a6cc46f3505584dffdde0; CONFORMANCE.md lists every test.

import (
	"bytes"
	"errors"
	"testing"
)

// test_tlv.py: TestTLVWriter.test_int (line 30) and TestTLVReader.test_int (line 140).
// Python ints beyond int64 raise there; Go's int64 cannot hold them at all.
func TestCHIPPythonInt(t *testing.T) {
	cases := []struct {
		v     int64
		hex   string
		write bool // the reader test covers only the first eight
	}{
		{0x00deadbeefca00fe, "03fe00caefbeadde00", true},
		{0x7cadbeef, "02efbead7c", true},
		{0x7cad, "01ad7c", true},
		{0x7c, "007c", true},
		{-0x5555555555555555, "03abaaaaaaaaaaaaaa", true},
		{-0x55555555, "02abaaaaaa", true},
		{-0x5555, "01abaa", true},
		{-0x55, "00ab", true},
		{0xdeadbeef, "03efbeadde00000000", false},
		{0xdead, "02adde0000", false},
		{0xad, "01ad00", false},
		{-0xaaaaaaaa, "03565555 55ffffffff", false},
		{-0xaaaa, "025655ffff", false},
		{-0xaa, "0156ff", false},
	}
	for _, c := range cases {
		w := NewWriter()
		w.Int(Anonymous(), c.v)
		got, err := w.Bytes()
		if err != nil || !bytes.Equal(got, hx(c.hex)) {
			t.Errorf("test_int write %d: got %x %v, want %s", c.v, got, err, c.hex)
		}
		vals, err := Decode(hx(c.hex))
		if err != nil || len(vals) != 1 || vals[0].Kind != KindInt || vals[0].Int != c.v {
			t.Errorf("test_int read %s: got %v %v", c.hex, vals, err)
		}
	}
}

// test_tlv.py: TestTLVWriter.test_uint (line 90) and TestTLVReader.test_uint (line 153).
// uint(-1) and uint(2**64) raise in Python; Go's uint64 cannot hold them.
func TestCHIPPythonUint(t *testing.T) {
	writes := []struct {
		v   uint64
		hex string
	}{
		{0xdeadbeefca0000fe, "07fe0000caefbeadde"},
		{0xdeadbeef, "06efbeadde"},
		{0xdead, "05adde"},
		{0xde, "04de"},
	}
	for _, c := range writes {
		w := NewWriter()
		w.Uint(Anonymous(), c.v)
		got, err := w.Bytes()
		if err != nil || !bytes.Equal(got, hx(c.hex)) {
			t.Errorf("test_uint write %d: got %x %v, want %s", c.v, got, err, c.hex)
		}
	}
	reads := []struct {
		hex string
		v   uint64
	}{
		{"07fe00caefbeadde00", 0x00deadbeefca00fe},
		{"06efbead7c", 0x7cadbeef},
		{"05ad7c", 0x7cad},
		{"047c", 0x7c},
		{"07abaaaaaaaaaaaaaa", 0xaaaaaaaaaaaaaaab},
		{"06abaaaaaa", 0xaaaaaaab},
		{"05abaa", 0xaaab},
		{"04ab", 0xab},
	}
	for _, c := range reads {
		vals, err := Decode(hx(c.hex))
		if err != nil || len(vals) != 1 || vals[0].Kind != KindUint || vals[0].Uint != c.v {
			t.Errorf("test_uint read %s: got %v %v", c.hex, vals, err)
		}
	}
}

func TestCHIPPythonContainers(t *testing.T) {
	list := func(children ...Value) Value { return Value{Kind: KindList, Children: children} }
	i := func(tag Tag, v int64) Value { return Value{Tag: tag, Kind: KindInt, Int: v} }
	u := func(n uint8, v uint64) Value { return Value{Tag: Context(n), Kind: KindUint, Uint: v} }
	descriptor := func(id uint64, l [3]uint64, last Value) []Value {
		return []Value{{Kind: KindStruct, Children: []Value{{Tag: Context(1), Kind: KindArray, Children: []Value{
			{Kind: KindStruct, Children: []Value{{Tag: Context(1), Kind: KindStruct, Children: []Value{
				u(0, id),
				{Tag: Context(1), Kind: KindList, Children: []Value{u(2, l[0]), u(3, l[1]), u(4, l[2])}},
				last,
			}}}},
		}}}}}
	}
	runChipCases(t, []chipCase{
		{
			src: "test_tlv.py: TestTLVWriter.test_list (line 115), TestTLVReader.test_list (line 182)", name: "test_list/flat",
			in: hx("17 0001 0002 200103 18"),
			write: func(w *Writer) {
				w.StartList(Anonymous())
				w.Int(Anonymous(), 1)
				w.Int(Anonymous(), 2)
				w.Int(Context(1), 3)
				w.End()
			},
			want:      []Value{list(i(Anonymous(), 1), i(Anonymous(), 2), i(Context(1), 3))},
			canonical: true,
		},
		{
			src: "test_tlv.py: TestTLVWriter.test_list (line 115), TestTLVReader.test_list (line 182)", name: "test_list/nested",
			in: hx("17 0001 17 0002 200304 18 18"),
			write: func(w *Writer) {
				w.StartList(Anonymous())
				w.Int(Anonymous(), 1)
				w.StartList(Anonymous())
				w.Int(Anonymous(), 2)
				w.Int(Context(3), 4)
				w.End()
				w.End()
			},
			want:      []Value{list(i(Anonymous(), 1), list(i(Anonymous(), 2), i(Context(3), 4)))},
			canonical: true,
		},
		{
			src: "test_tlv.py: TestTLVReader.test_structure (line 168)", name: "test_structure/1",
			in:        hx("15 3601 15 3501 2600bfa25516 3701 240200 240328 240400 18 240201 18 18 18 18"),
			want:      descriptor(374710975, [3]uint64{0, 40, 0}, u(2, 1)),
			canonical: true,
		},
		{
			src: "test_tlv.py: TestTLVReader.test_structure (line 168)", name: "test_structure/2",
			in: hx("15 3601 15 3501 2600bfa25516 3701 240200 240328 240401 18 2c0218" +
				"4e6f726469632053656d69636f6e647563746f7220415341 18 18 18 18"),
			want:      descriptor(374710975, [3]uint64{0, 40, 1}, Value{Tag: Context(2), Kind: KindString, Str: "Nordic Semiconductor ASA"}),
			canonical: true,
		},
		{
			src: "test_tlv.py: TestTLVReader.test_structure (line 168)", name: "test_structure/3",
			in:        hx("15 3601 15 3501 260019e67887 3701 240201 240306 240400 18 2802 18 18 18 18"),
			want:      descriptor(2272847385, [3]uint64{1, 6, 0}, Value{Tag: Context(2), Kind: KindBool}),
			canonical: true,
		},
	})
}

// test_tlv.py: TestTLVReader.test_nesting_depth_limit (line 198); MaxDepth is 32 as there.
func TestCHIPPythonNestingDepth(t *testing.T) {
	nest := func(open []byte, n int, inner []byte) []byte {
		return cat(bytes.Repeat(open, n), inner, bytes.Repeat([]byte{typeEndOfCont}, n))
	}
	structs := func(n int) []byte {
		return cat([]byte{0x15}, nest([]byte{0x35, 0x01}, n-1, []byte{0x34, 0x01}), []byte{typeEndOfCont})
	}
	ok := map[string][]byte{
		"arrays_32":  nest([]byte{0x16}, 32, nil),
		"structs_32": structs(32),
	}
	for name, b := range ok {
		if _, err := Decode(b); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	tooDeep := map[string][]byte{
		"arrays_33":   nest([]byte{0x16}, 33, nil),
		"structs_33":  structs(33),
		"arrays_1500": nest([]byte{0x16}, 1500, nil),
	}
	for name, b := range tooDeep {
		if _, err := Decode(b); !errors.Is(err, ErrTooDeep) {
			t.Errorf("%s: got %v, want ErrTooDeep", name, err)
		}
	}
}
