package fabric

import (
	"testing"

	"github.com/Domktorymysli/vclu-loom/storage"
)

// FuzzLoad stores arbitrary index, meta and LKGT records next to a good fabric: New either
// fails with an error or loads fabrics that satisfy the table's invariants. No panic.
func FuzzLoad(f *testing.F) {
	f.Add([]byte{0x15, 0x24, 0x01, 0x02, 0x36, 0x02, 0x04, 0x01, 0x18, 0x18}, []byte{0x15, 0x24, 0x01, 0xf1, 0x18}, []byte{1, 2, 3, 4})
	f.Add([]byte{}, []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, index, meta, lkgt []byte) {
		s := storage.NewMemory()
		tb := newTable(t, s, testCertNotBefore)
		if _, err := tb.Add(chipFabric(t, "Node01_01")); err != nil {
			t.Fatal(err)
		}
		_ = s.Set(keyIndex, index)
		_ = s.Set(fabricKey(1, "meta"), meta)
		_ = s.Set(keyLKGT, lkgt)
		back, err := New(Config{Store: s})
		if err != nil {
			return
		}
		for _, fb := range back.All() {
			if fb.Index() < MinIndex || fb.Index() > MaxIndex || len(fb.Label()) > MaxLabelLength || len(fb.ipk) > MaxEpochKeys {
				t.Fatalf("loaded fabric breaks invariants: %d %q %d", fb.Index(), fb.Label(), len(fb.ipk))
			}
		}
	})
}
