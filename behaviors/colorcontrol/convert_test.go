package colorcontrol

import "testing"

func near16(got, want uint16, tol int) bool { return abs(int32(got)-int32(want)) <= int32(tol) }

func near8(got, want uint8, tol int) bool { return abs(int32(got)-int32(want)) <= int32(tol) }

// xy encodes a chromaticity as CurrentX/CurrentY (value*65536, 3.2.7.4).
func xy(x, y float64) (uint16, uint16) { return toUnit16(x), toUnit16(y) }

// The sRGB primaries and white point (IEC 61966-2-1: red 0.64/0.33, green 0.30/0.60,
// blue 0.15/0.06, D65 0.3127/0.3290) through HSToXY and back.
func TestHSToXYPrimaries(t *testing.T) {
	for _, c := range []struct {
		name      string
		hue, sat  uint8
		wantX, wy float64
	}{
		{"red", 0, 254, 0.64, 0.33},
		{"green", 85, 254, 0.30, 0.60}, // 85 is 120.47°
		{"blue", 169, 254, 0.15, 0.06}, // 169 is 239.5°
		{"white", 0, 0, 0.3127, 0.3290},
	} {
		x, y := HSToXY(c.hue, c.sat)
		wx, wy := xy(c.wantX, c.wy)
		if !near16(x, wx, 400) || !near16(y, wy, 400) { // 400/65536 is 0.006
			t.Errorf("%s: %d,%d want %d,%d", c.name, x, y, wx, wy)
		}
		if c.sat == 0 {
			continue
		}
		h, s := XYToHS(x, y)
		if !near8(h, c.hue, 1) || !near8(s, c.sat, 2) {
			t.Errorf("%s back: %d,%d", c.name, h, s)
		}
	}
}

// Black-body chromaticities (CIE 1931, Planckian locus): 2700 K 0.4599/0.4106, 4000 K
// 0.3805/0.3768, 6500 K 0.3135/0.3237; McCamy back within 2 %.
func TestMireds(t *testing.T) {
	for _, c := range []struct {
		mireds uint16
		x, y   float64
	}{{370, 0.4599, 0.4106}, {250, 0.3805, 0.3768}, {154, 0.3135, 0.3237}} {
		x, y := MiredsToXY(c.mireds)
		wx, wy := xy(c.x, c.y)
		if !near16(x, wx, 200) || !near16(y, wy, 200) {
			t.Errorf("%d mireds: %d,%d want %d,%d", c.mireds, x, y, wx, wy)
		}
		if m := XYToMireds(x, y); !near16(m, c.mireds, int(c.mireds)/50) {
			t.Errorf("%d mireds back: %d", c.mireds, m)
		}
	}
	if m := XYToMireds(xy(0.3127, 0.3290)); !near16(m, 154, 1) { // D65 is 6504 K
		t.Errorf("D65: %d", m)
	}
	if m := XYToMireds(0, 0xFEFF); m < MinMireds || m > MaxMireds { // far off the locus: still in range
		t.Errorf("off locus: %d", m)
	}
}

func TestRGB(t *testing.T) {
	for _, c := range []struct {
		c       Color
		r, g, b uint8
	}{
		{Color{Mode: hsMode, Hue: 0, Saturation: 254}, 255, 0, 0},
		{Color{Mode: hsMode, Hue: 0, Saturation: 0}, 255, 255, 255},
		{Color{Mode: hsMode, Hue: 127, Saturation: 254}, 0, 255, 253}, // 180° cyan
	} {
		if r, g, b := c.c.RGB(); !near8(r, c.r, 2) || !near8(g, c.g, 2) || !near8(b, c.b, 2) {
			t.Errorf("%+v: %d,%d,%d", c.c, r, g, b)
		}
	}
	x, y := xy(0.64, 0.33)
	if r, g, b := (Color{Mode: xyMode, X: x, Y: y}).RGB(); r != 255 || g > 3 || b > 3 {
		t.Errorf("xy red: %d,%d,%d", r, g, b)
	}
	if r, g, b := (Color{Mode: xyMode, X: 20493, Y: 21561}).RGB(); r < 250 || g < 250 || b < 250 {
		t.Errorf("xy white: %d,%d,%d", r, g, b)
	}
	if r, g, b := (Color{Mode: ctMode, Mireds: 500}).RGB(); r != 255 || g >= r || b >= g { // 2000 K is orange
		t.Errorf("2000 K: %d,%d,%d", r, g, b)
	}
	if r, g, b, w := (Color{Mode: hsMode, Saturation: 0}).RGBW(); r != 0 || g != 0 || b != 0 || w != 255 {
		t.Errorf("white RGBW: %d,%d,%d,%d", r, g, b, w)
	}
	if r, g, b, w := (Color{Mode: hsMode, Hue: 0, Saturation: 127}).RGBW(); r != 127 || g != 0 || b != 0 || w != 128 {
		t.Errorf("pink RGBW: %d,%d,%d,%d", r, g, b, w)
	}
	if h, s, l := FromRGB(255, 0, 0); h != 0 || s != 254 || l != 254 {
		t.Errorf("FromRGB red: %d,%d,%d", h, s, l)
	}
	if h, s, l := FromRGB(0, 0, 128); !near8(h, 169, 1) || s != 254 || !near8(l, 127, 1) {
		t.Errorf("FromRGB navy: %d,%d,%d", h, s, l)
	}
	if _, s, l := FromRGB(0, 0, 0); s != 0 || l != 0 {
		t.Errorf("FromRGB black: %d,%d", s, l)
	}
}

// Every HS value round-trips through RGB (what vclu reports back) within one step.
func TestHSRoundTripThroughRGB(t *testing.T) {
	for h := 0; h <= MaxHue; h++ {
		for _, s := range []uint8{60, 127, 254} {
			r, g, b := HSToRGB(uint8(h), s)
			h2, s2, _ := FromRGB(r, g, b)
			dh := abs(int32(h2) - int32(h))
			if dh > 127 {
				dh = 254 - dh
			}
			if dh > 1 || !near8(s2, s, 2) {
				t.Fatalf("%d,%d -> %d,%d,%d -> %d,%d", h, s, r, g, b, h2, s2)
			}
		}
	}
}

func TestTo(t *testing.T) {
	c := Color{Mode: ctMode, Mireds: 154}
	if x := c.To(xyMode, 1, MaxMireds); x.Mode != xyMode || x.Mireds != 0 || !near16(x.X, 20545, 200) {
		t.Errorf("%+v", x)
	}
	if h := c.To(hsMode, 1, MaxMireds); h.Mode != hsMode || h.Saturation > 10 { // 6500 K is nearly white
		t.Errorf("%+v", h)
	}
	if m := (Color{Mode: hsMode, Hue: 0, Saturation: 254}).To(ctMode, 153, 500); m.Mireds < 153 || m.Mireds > 500 {
		t.Errorf("clamped: %+v", m)
	}
	if got := (Color{Mode: xyMode, X: 1, Y: 2}).To(xyMode, 1, 2); got.X != 1 || got.Y != 2 {
		t.Errorf("%+v", got)
	}
}
