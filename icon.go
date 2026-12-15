package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"math"
)

// The app icon: the letters AI under a golden halo, on a dark rounded
// square so it reads on any desktop. It is drawn here, from the same shapes
// as the mark in the app's menu, so no image tool is needed to make the
// Windows .ico, the macOS .icns or the Linux PNG.

// iconSVG is the same icon for the Linux icon theme and the web.
const iconSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64">
<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#ffe9a3"/><stop offset=".45" stop-color="#f2c14e"/><stop offset="1" stop-color="#b8860b"/></linearGradient></defs>
<rect width="64" height="64" rx="14" fill="#10141c"/>
<g transform="translate(7.6 8) scale(0.76)">
<ellipse cx="32" cy="13" rx="20" ry="5.5" fill="none" stroke="url(#g)" stroke-width="3.6"/>
<path d="M9 58 L22 26 L35 58 M14.5 46 H29.5" fill="none" stroke="#e6e9ef" stroke-width="7" stroke-linejoin="round" stroke-linecap="round"/>
<path d="M48 26 V58" stroke="#e6e9ef" stroke-width="7" stroke-linecap="round"/>
</g>
</svg>
`

type seg struct{ ax, ay, bx, by float64 }

var (
	iconStrokes = []seg{{9, 58, 22, 26}, {22, 26, 35, 58}, {14.5, 46, 29.5, 46}, {48, 26, 48, 58}}
	iconBG      = color.NRGBA{0x10, 0x14, 0x1c, 0xff}
	iconFG      = color.NRGBA{0xe6, 0xe9, 0xef, 0xff}
)

func segDist(px, py float64, s seg) float64 {
	dx, dy := s.bx-s.ax, s.by-s.ay
	t := ((px-s.ax)*dx + (py-s.ay)*dy) / (dx*dx + dy*dy)
	t = math.Max(0, math.Min(1, t))
	return math.Hypot(px-(s.ax+t*dx), py-(s.ay+t*dy))
}

// gold follows the halo's gradient, from light at the top left to dark.
func gold(x, y float64) color.NRGBA {
	t := math.Max(0, math.Min(1, ((x-12)+(y-7.5))/52))
	lerp := func(a, b color.NRGBA, f float64) color.NRGBA {
		m := func(p, q uint8) uint8 { return uint8(float64(p) + (float64(q)-float64(p))*f) }
		return color.NRGBA{m(a.R, b.R), m(a.G, b.G), m(a.B, b.B), 255}
	}
	c0, c1, c2 := color.NRGBA{0xff, 0xe9, 0xa3, 255}, color.NRGBA{0xf2, 0xc1, 0x4e, 255}, color.NRGBA{0xb8, 0x86, 0x0b, 255}
	if t < .45 {
		return lerp(c0, c1, t/.45)
	}
	return lerp(c1, c2, (t-.45)/.55)
}

// iconSample says the colour at a point of the 64-unit square, or nothing.
func iconSample(x, y float64) (color.NRGBA, bool) {
	// rounded square, corner radius 14
	cx, cy := math.Max(14, math.Min(50, x)), math.Max(14, math.Min(50, y))
	if x < 0 || y < 0 || x > 64 || y > 64 || math.Hypot(x-cx, y-cy) > 14 {
		return color.NRGBA{}, false
	}
	// the mark, scaled 0.76 into the square
	mx, my := (x-7.6)/0.76, (y-8)/0.76
	for _, s := range iconStrokes {
		if segDist(mx, my, s) <= 3.5 {
			return iconFG, true
		}
	}
	// halo: distance to the ellipse, from its implicit equation
	ex, ey := mx-32, my-13
	const rx, ry = 20.0, 5.5
	f := ex*ex/(rx*rx) + ey*ey/(ry*ry) - 1
	g := math.Hypot(2*ex/(rx*rx), 2*ey/(ry*ry))
	if g > 0 && math.Abs(f)/g <= 1.8 {
		return gold(mx, my), true
	}
	return iconBG, true
}

// renderIcon draws the icon at size×size, 4×4 samples a pixel.
func renderIcon(size int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	const n = 4
	unit := 64 / float64(size)
	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var r, g, b, a float64
			for sy := 0; sy < n; sy++ {
				for sx := 0; sx < n; sx++ {
					c, ok := iconSample((float64(px)+(float64(sx)+.5)/n)*unit, (float64(py)+(float64(sy)+.5)/n)*unit)
					if ok {
						r, g, b, a = r+float64(c.R), g+float64(c.G), b+float64(c.B), a+1
					}
				}
			}
			if a > 0 {
				img.SetNRGBA(px, py, color.NRGBA{uint8(r / a), uint8(g / a), uint8(b / a), uint8(255 * a / (n * n))})
			}
		}
	}
	return img
}

func iconPNG(size int) []byte {
	var b bytes.Buffer
	_ = png.Encode(&b, renderIcon(size))
	return b.Bytes()
}

// iconICO is a Windows icon holding PNG images (Windows Vista and later).
func iconICO() []byte {
	sizes := []int{16, 32, 48, 256}
	imgs := make([][]byte, len(sizes))
	for i, s := range sizes {
		imgs[i] = iconPNG(s)
	}
	var b bytes.Buffer
	le := func(v any) { _ = binary.Write(&b, binary.LittleEndian, v) }
	le(uint16(0))
	le(uint16(1)) // icon
	le(uint16(len(sizes)))
	off := 6 + 16*len(sizes)
	for i, s := range sizes {
		d := uint8(s)
		if s >= 256 {
			d = 0 // 0 means 256
		}
		b.WriteByte(d)
		b.WriteByte(d)
		b.WriteByte(0) // no palette
		b.WriteByte(0)
		le(uint16(1))  // planes
		le(uint16(32)) // bits per pixel
		le(uint32(len(imgs[i])))
		le(uint32(off))
		off += len(imgs[i])
	}
	for _, im := range imgs {
		b.Write(im)
	}
	return b.Bytes()
}

// iconICNS is a macOS icon holding PNG images.
func iconICNS() []byte {
	var body bytes.Buffer
	for _, e := range []struct {
		typ  string
		size int
	}{{"ic07", 128}, {"ic08", 256}, {"ic09", 512}} {
		p := iconPNG(e.size)
		body.WriteString(e.typ)
		_ = binary.Write(&body, binary.BigEndian, uint32(8+len(p)))
		body.Write(p)
	}
	var b bytes.Buffer
	b.WriteString("icns")
	_ = binary.Write(&b, binary.BigEndian, uint32(8+body.Len()))
	b.Write(body.Bytes())
	return b.Bytes()
}
