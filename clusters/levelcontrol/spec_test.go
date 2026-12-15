package levelcontrol

// Hand-made vectors (no official byte-level source exists for this cluster): the field
// rules of spec 7.4.1, 7.19.1.3 and 10.3 applied to MoveToLevel.

import (
	"bytes"
	"errors"
	"testing"

	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

func TestMoveToLevelVectors(t *testing.T) {
	// {0 = 254U, 1 = null, 2 = 0U, 3 = 0U}
	withNull := []byte{0x15, 0x24, 0x00, 0xFE, 0x34, 0x01, 0x24, 0x02, 0x00, 0x24, 0x03, 0x00, 0x18}
	for _, v := range []interface {
		EncodeTLV(*tlv.Writer, tlv.Tag) error
		DecodeTLV(*tlv.Reader) error
	}{
		&MoveToLevelRequest{Level: 254, TransitionTime: dm.Null[uint16]()},
		&MoveToLevelWithOnOffRequest{Level: 254, TransitionTime: dm.Null[uint16]()},
	} {
		w := tlv.NewWriter()
		if err := v.EncodeTLV(w, tlv.Anonymous()); err != nil {
			t.Fatal(err)
		}
		if got, _ := w.Bytes(); !bytes.Equal(got, withNull) {
			t.Errorf("%T: % x", v, got)
		}
	}
	cases := []struct {
		name string
		in   []byte
		want error
	}{
		{"null transition time", withNull, nil},
		{"transition time 0xFFFF is the null marker", []byte{0x15, 0x24, 0x00, 0x01, 0x25, 0x01, 0xFF, 0xFF, 0x24, 0x02, 0x00, 0x24, 0x03, 0x00, 0x18}, dm.ErrRange},
		{"OptionsOverride missing", []byte{0x15, 0x24, 0x00, 0x01, 0x34, 0x01, 0x24, 0x02, 0x00, 0x18}, dm.ErrMissing},
		{"level 256", []byte{0x15, 0x25, 0x00, 0x00, 0x01, 0x34, 0x01, 0x24, 0x02, 0x00, 0x24, 0x03, 0x00, 0x18}, dm.ErrRange},
		{"level signed", []byte{0x15, 0x20, 0x00, 0x01, 0x34, 0x01, 0x24, 0x02, 0x00, 0x24, 0x03, 0x00, 0x18}, tlv.ErrType},
	}
	for _, c := range cases {
		r := tlv.NewReader(c.in)
		_ = r.Next()
		var m MoveToLevelRequest
		err := m.DecodeTLV(r)
		if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}
