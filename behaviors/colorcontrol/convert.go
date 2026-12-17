package colorcontrol

import (
	"math"

	cc "github.com/Domktorymysli/vclu-loom/clusters/colorcontrol"
)

// Conversions between the Color Control representations (CurrentHue/CurrentSaturation,
// CIE 1931 xy, color temperature in mireds) and 8-bit sRGB. Hue 0..254 spans 0..360°
// and saturation 0..254 spans 0..1 (3.2.7.2, 3.2.7.3); x and y are value/65536 (3.2.7.5,
// 3.2.7.6); mireds are 1e6/kelvin (3.2.7.9).
// The xy math is the sRGB (IEC 61966-2-1) D65 matrix with its transfer function.

// d65 is the sRGB white point, the xy of white and of an unknown color.
var d65 = [2]float64{0.3127, 0.3290}

func hueDeg(h uint8) float64 { return float64(h) * 360 / 254 }

func unit16(v uint16) float64 { return float64(v) / 65536 }

func toUnit16(v float64) uint16 {
	return uint16(math.Min(math.Max(math.Round(v*65536), 0), MaxXY))
}

func round8(v float64) uint8 { return uint8(math.Min(math.Max(math.Round(v), 0), 255)) }

// hsv returns r, g, b in 0..1 for a hue in degrees, saturation and value in 0..1.
func hsv(h, s, v float64) (float64, float64, float64) {
	h = math.Mod(h, 360) / 60
	c := v * s
	x := c * (1 - math.Abs(math.Mod(h, 2)-1))
	var r, g, b float64
	switch {
	case h < 1:
		r, g = c, x
	case h < 2:
		r, g = x, c
	case h < 3:
		g, b = c, x
	case h < 4:
		g, b = x, c
	case h < 5:
		r, b = x, c
	default:
		r, b = c, x
	}
	m := v - c
	return r + m, g + m, b + m
}

// toHSV returns hue in degrees, saturation and value of r, g, b in 0..1.
func toHSV(r, g, b float64) (h, s, v float64) {
	v = math.Max(r, math.Max(g, b))
	d := v - math.Min(r, math.Min(g, b))
	if v > 0 {
		s = d / v
	}
	switch {
	case d == 0:
		h = 0
	case v == r:
		h = 60 * math.Mod((g-b)/d, 6)
	case v == g:
		h = 60 * ((b-r)/d + 2)
	default:
		h = 60 * ((r-g)/d + 4)
	}
	if h < 0 {
		h += 360
	}
	return h, s, v
}

func linear(c float64) float64 {
	if c <= 0.04045 {
		return c / 12.92
	}
	return math.Pow((c+0.055)/1.055, 2.4)
}

func gamma(c float64) float64 {
	if c <= 0.0031308 {
		return 12.92 * c
	}
	return 1.055*math.Pow(c, 1/2.4) - 0.055
}

// rgbToXY returns the chromaticity of an sRGB color (components 0..1, gamma encoded).
func rgbToXY(r, g, b float64) (float64, float64) {
	r, g, b = linear(r), linear(g), linear(b)
	X := 0.4124*r + 0.3576*g + 0.1805*b
	Y := 0.2126*r + 0.7152*g + 0.0722*b
	Z := 0.0193*r + 0.1192*g + 0.9505*b
	if X+Y+Z == 0 {
		return d65[0], d65[1]
	}
	return X / (X + Y + Z), Y / (X + Y + Z)
}

// xyToRGB returns the brightest sRGB color (components 0..1, gamma encoded) of a
// chromaticity; colors outside the sRGB gamut lose their negative components.
func xyToRGB(x, y float64) (float64, float64, float64) {
	if y <= 0 {
		x, y = d65[0], d65[1]
	}
	X, Y, Z := x/y, 1.0, (1-x-y)/y
	r := 3.2406*X - 1.5372*Y - 0.4986*Z
	g := -0.9689*X + 1.8758*Y + 0.0415*Z
	b := 0.0557*X - 0.2040*Y + 1.0570*Z
	r, g, b = math.Max(r, 0), math.Max(g, 0), math.Max(b, 0)
	m := math.Max(r, math.Max(g, b))
	if m == 0 {
		return 1, 1, 1
	}
	return gamma(r / m), gamma(g / m), gamma(b / m)
}

// kelvinToXY is the Planckian locus (Kim et al. cubic spline, 1667 K to 25000 K).
func kelvinToXY(t float64) (float64, float64) {
	t = math.Min(math.Max(t, 1667), 25000)
	var x float64
	if t <= 4000 {
		x = -0.2661239e9/(t*t*t) - 0.2343589e6/(t*t) + 0.8776956e3/t + 0.179910
	} else {
		x = -3.0258469e9/(t*t*t) + 2.1070379e6/(t*t) + 0.2226347e3/t + 0.240390
	}
	var y float64
	switch {
	case t <= 2222:
		y = -1.1063814*x*x*x - 1.34811020*x*x + 2.18555832*x - 0.20219683
	case t <= 4000:
		y = -0.9549476*x*x*x - 1.37418593*x*x + 2.09137015*x - 0.16748867
	default:
		y = 3.0817580*x*x*x - 5.87338670*x*x + 3.75112997*x - 0.37001483
	}
	return x, y
}

// xyToKelvin is McCamy's approximation of the correlated color temperature.
func xyToKelvin(x, y float64) float64 {
	n := (x - 0.3320) / (0.1858 - y)
	return 449*n*n*n + 3525*n*n + 6823.3*n + 5520.33
}

// HSToXY converts CurrentHue and CurrentSaturation to CurrentX and CurrentY.
func HSToXY(hue, sat uint8) (x, y uint16) {
	fx, fy := rgbToXY(hsv(hueDeg(hue), float64(sat)/254, 1))
	return toUnit16(fx), toUnit16(fy)
}

// XYToHS converts CurrentX and CurrentY to CurrentHue and CurrentSaturation.
func XYToHS(x, y uint16) (hue, sat uint8) {
	h, s, _ := toHSV(xyToRGB(unit16(x), unit16(y)))
	return uint8(math.Min(math.Round(h*254/360), MaxHue)), round8(s * 254)
}

// MiredsToXY converts a color temperature to the chromaticity of a black body.
func MiredsToXY(mireds uint16) (x, y uint16) {
	fx, fy := kelvinToXY(1e6 / float64(max(mireds, 1)))
	return toUnit16(fx), toUnit16(fy)
}

// XYToMireds returns the correlated color temperature of a chromaticity, 1..0xFEFF.
func XYToMireds(x, y uint16) uint16 {
	k := xyToKelvin(unit16(x), unit16(y))
	if k <= 0 {
		return MaxMireds
	}
	return uint16(math.Min(math.Max(math.Round(1e6/k), MinMireds), MaxMireds))
}

// HSToRGB returns the sRGB color of a hue and saturation at full brightness.
func HSToRGB(hue, sat uint8) (r, g, b uint8) {
	fr, fg, fb := hsv(hueDeg(hue), float64(sat)/254, 1)
	return round8(fr * 255), round8(fg * 255), round8(fb * 255)
}

// XYToRGB returns the brightest sRGB color of a chromaticity.
func XYToRGB(x, y uint16) (r, g, b uint8) {
	fr, fg, fb := xyToRGB(unit16(x), unit16(y))
	return round8(fr * 255), round8(fg * 255), round8(fb * 255)
}

// MiredsToRGB returns the sRGB color of a black body at full brightness.
func MiredsToRGB(mireds uint16) (r, g, b uint8) { return XYToRGB(MiredsToXY(mireds)) }

// FromRGB returns the hue, saturation and level (1..254, 0 for black) of an sRGB color,
// for reporting what an RGB(W) output shows with Report and the Level Control Report.
func FromRGB(r, g, b uint8) (hue, sat, level uint8) {
	h, s, v := toHSV(float64(r)/255, float64(g)/255, float64(b)/255)
	return uint8(math.Min(math.Round(h*254/360), MaxHue)), round8(s * 254), round8(v * 254)
}

// RGB is the color at full brightness in 8-bit sRGB; the brightness is Level Control's.
func (c Color) RGB() (r, g, b uint8) {
	switch c.Mode {
	case cc.ColorModeCurrentXAndCurrentY:
		return XYToRGB(c.X, c.Y)
	case cc.ColorModeColorTemperatureMireds:
		return MiredsToRGB(c.Mireds)
	}
	return HSToRGB(c.Hue, c.Saturation)
}

// RGBW is RGB with the common part of the three channels moved to a white channel.
func (c Color) RGBW() (r, g, b, w uint8) {
	r, g, b = c.RGB()
	w = min(r, g, b)
	return r - w, g - w, b - w, w
}

// To returns the color in another mode (CT is clamped to min..max mireds).
func (c Color) To(mode cc.ColorModeEnum, minMireds, maxMireds uint16) Color {
	if c.Mode == mode {
		return c
	}
	out := Color{Mode: mode}
	x, y := c.X, c.Y
	switch c.Mode {
	case cc.ColorModeCurrentHueAndCurrentSaturation:
		x, y = HSToXY(c.Hue, c.Saturation)
	case cc.ColorModeColorTemperatureMireds:
		x, y = MiredsToXY(c.Mireds)
	}
	switch mode {
	case cc.ColorModeCurrentHueAndCurrentSaturation:
		out.Hue, out.Saturation = XYToHS(x, y)
	case cc.ColorModeCurrentXAndCurrentY:
		out.X, out.Y = x, y
	case cc.ColorModeColorTemperatureMireds:
		out.Mireds = min(max(XYToMireds(x, y), minMireds), maxMireds)
	}
	return out
}
