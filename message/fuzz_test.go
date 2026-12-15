package message

// Fuzz targets for every decoder of network input (AGENTS.md). Seeds are the
// official vectors of chip_test.go.

import (
	"bytes"
	"encoding/hex"
	"reflect"
	"testing"

	"github.com/Domktorymysli/vclu-loom/mcrypto"
)

func seeds(f *testing.F, hexes ...string) {
	for _, s := range hexes {
		b, _ := hex.DecodeString(s)
		f.Add(b)
	}
}

func messageSeeds(f *testing.F) {
	for _, v := range specComplianceVectors {
		seeds(f, v.encoded)
	}
	for _, v := range dispatchVectors {
		seeds(f, v.plain, v.encrypted, v.privacy)
	}
	seeds(f, "05000020cccccccc1111111111111111dddddddddddddddd0400e4e3e2e1"+"09cceeee66660400e4e3e2e1bbbb", "", "06")
}

// Decode never panics; what decodes re-encodes to the same bytes up to
// reserved bits, and decodes back to the same header.
func FuzzDecodeHeader(f *testing.F) {
	messageSeeds(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		h, n, err := DecodeHeader(b)
		if err != nil {
			return
		}
		if n > len(b) || n != h.Size() {
			t.Fatalf("n=%d size=%d len=%d", n, h.Size(), len(b))
		}
		re, err := h.Append(nil)
		if err != nil {
			t.Fatalf("decoded header does not encode: %v", err)
		}
		want := append([]byte(nil), b[:n]...)
		want[0] &^= 0x08 // reserved Message Flags bit
		want[3] &^= 0x1c // reserved Security Flags bits
		if !bytes.Equal(re, want) {
			t.Fatalf("re-encoded % x, want % x", re, want)
		}
		h2, n2, err := DecodeHeader(re)
		if err != nil || n2 != n || !reflect.DeepEqual(h, h2) {
			t.Fatalf("round trip %+v -> %+v, %v", h, h2, err)
		}
	})
}

func FuzzDecodeProtocolHeader(f *testing.F) {
	seeds(f, "01cceeee6666bbbb", "08cceeee66660400e4e3e2e1bbbb", "09cceeee66660400e4e3e2e1bbbb",
		"0564ee0e207d", "161001000100f1ff0300000099", "1001010000000100")
	f.Fuzz(func(t *testing.T, b []byte) {
		p, n, err := DecodeProtocolHeader(b)
		if err != nil {
			return
		}
		if n > len(b) {
			t.Fatalf("n=%d len=%d", n, len(b))
		}
		re, err := p.Append(nil)
		if err != nil || len(re) != p.Size() {
			t.Fatalf("encode: %d bytes, size %d, %v", len(re), p.Size(), err)
		}
		p2, n2, err := DecodeProtocolHeader(re)
		if err != nil || n2 != len(re) || !reflect.DeepEqual(p, p2) {
			t.Fatalf("round trip %+v -> %+v, %v", p, p2, err)
		}
		// Without a V flag carrying vendor 0 and reserved bits, the bytes match.
		if b[0]&0xe0 == 0 && (b[0]&exV == 0 || p.Protocol.Vendor != 0) && !bytes.Equal(re, b[:n]) {
			t.Fatalf("re-encoded % x, want % x", re, b[:n])
		}
	})
}

// Deobfuscate never panics, never changes the length, and Obfuscate undoes it.
func FuzzDeobfuscate(f *testing.F) {
	messageSeeds(f)
	pk, _ := hex.DecodeString("bfe9da016a765365f2dd97a9f939e425")
	f.Fuzz(func(t *testing.T, b []byte) {
		orig := append([]byte(nil), b...)
		out, err := Deobfuscate(pk, b)
		if !bytes.Equal(b, orig) {
			t.Fatal("input modified")
		}
		if err != nil {
			return
		}
		if len(out) != len(b) {
			t.Fatalf("length %d -> %d", len(b), len(out))
		}
		if err := Obfuscate(pk, out); err != nil || !bytes.Equal(out, b) {
			t.Fatalf("obfuscate(deobfuscate(x)) != x: %v", err)
		}
	})
}

func testAEAD(t testing.TB) interface {
	Seal(dst, nonce, plaintext, additionalData []byte) []byte
	Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
	NonceSize() int
	Overhead() int
} {
	a, err := mcrypto.NewAEAD([]byte("0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// The receive path (decode, open, protocol header) never panics; what opens was sealed.
func FuzzOpen(f *testing.F) {
	messageSeeds(f)
	a := testAEAD(f)
	h := Header{SessionID: 1, MessageCounter: 2}
	good, _ := Seal(nil, a, &h, 0, unhex(f, "0564ee0e207d"))
	f.Add(good)
	f.Fuzz(func(t *testing.T, b []byte) {
		h, n, err := DecodeHeader(b)
		if err != nil || h.Unsecured() {
			return
		}
		pt, err := Open(nil, a, b, &h, n, h.Source)
		if err != nil {
			return
		}
		re, err := Seal(nil, a, &h, h.Source, pt)
		if err != nil || len(re) != len(b) {
			t.Fatalf("reseal: %d bytes, %v", len(re), err)
		}
		_, _, _ = DecodeProtocolHeader(pt)
	})
}

// Reception against a model that keeps every counter it has accepted and
// applies the rules of 4.6.5.2 and 4.6.5.3 literally.
func FuzzReception(f *testing.F) {
	f.Add(uint32(0), []byte{1, 2, 3}, uint8(0))
	f.Add(uint32(0xFFFFFFF0), []byte{0x20, 0x01, 0xff, 0x40, 0x10}, uint8(1))
	f.Add(uint32(0x7FFFFFFF), []byte{0x80, 0x01, 0x7f}, uint8(2))
	f.Fuzz(func(t *testing.T, start uint32, steps []byte, mode uint8) {
		kind := mode % 3 // 0 unicast, 1 group, 2 unencrypted
		r := TrustFirst(start)
		max, seen := start, map[uint32]bool{start: true}
		c := start
		for i, s := range steps {
			// Small signed steps from the previous counter, occasionally a big jump.
			c += uint32(int32(int8(s)))
			if s == 0x80 {
				c += 1 << 31
			}
			d := c - max
			inWindow := d != 0 && max-c <= WindowSize
			future := d >= 1 && d <= 1<<31-1
			if kind == 0 {
				future = c > max
			}
			var want, newMax bool
			switch kind {
			case 0, 1:
				want = future || (inWindow && !seen[c])
				newMax = future
			case 2:
				dup := c == max || (inWindow && seen[c])
				want = !dup
				newMax = !inWindow
			}
			var err error
			switch kind {
			case 0:
				err = r.CheckUnicast(c)
			case 1:
				err = r.CheckGroup(c)
			case 2:
				err = r.CheckUnencrypted(c)
			}
			if (err == nil) != want {
				t.Fatalf("step %d: kind %d counter %#x max %#x: got %v, want accept=%v", i, kind, c, max, err, want)
			}
			if !want {
				continue
			}
			switch kind {
			case 0:
				r.CommitUnicast(c)
			case 1:
				r.CommitGroup(c)
			case 2:
				r.CommitUnencrypted(c)
			}
			if newMax {
				// Counters seen before a jump past the window can never be in the new one.
				if d > WindowSize {
					seen = map[uint32]bool{}
				}
				max = c
			}
			seen[c] = true
			if r.Max() != max {
				t.Fatalf("step %d: max %#x, model %#x", i, r.Max(), max)
			}
		}
	})
}
