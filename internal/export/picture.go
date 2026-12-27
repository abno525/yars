package export

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"image"
	"image/gif"
	"image/jpeg"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

// pictures puts a report's pictures into dir, where pandoc runs, and gives
// their names for the text; the theme's filter (theme.lua) hands them to
// pandoc. In the text, as data URIs, pandoc holds each many times over: a few
// hundred megabytes for one screenshot.
type pictures struct {
	dir string
	n   int
	err error // of the first that could not be written
}

// add is an Input.imageSrc.
func (p *pictures) add(_ *finding.Finding, _, ct string, data []byte) string {
	p.n++
	data, ct = printable(data, ct)
	name := fmt.Sprintf("picture-%d.%s", p.n, strings.TrimPrefix(ct, "image/"))
	if err := os.WriteFile(filepath.Join(p.dir, name), data, 0o600); err != nil && p.err == nil {
		p.err = err
	}
	return name
}

// pictureNames are the pictures of one document that has them as files, by the
// name in small letters: Windows and macOS, where a ZIP is unpacked, take
// Shot.png and shot.png for one file.
type pictureNames map[string]struct{ name, sum string }

// give is the name of the picture data in the document: want, or want with a
// number when another picture has it. fresh: the document did not have it yet.
func (p pictureNames) give(want string, data []byte) (name string, fresh bool) {
	sum := hexSum(data)
	name = store.FreeName(want, func(n string) bool {
		had, taken := p[strings.ToLower(n)]
		return taken && had.sum != sum
	})
	low := strings.ToLower(name)
	if had, there := p[low]; there {
		return had.name, false
	}
	p[low] = struct{ name, sum string }{name, sum}
	return name, true
}

// pixelsToInch is how many pixels to the inch a PNG or a JPEG says it has: 72,
// as pandoc and xelatex take it, when it says nothing or what no picture has.
func pixelsToInch(data []byte) float64 {
	if n, _, _ := density(data); n >= 36 && n <= 4800 {
		return n
	}
	return 72
}

// The room a picture has on a page of the report, in millimetres: the width of
// the text, and a height that leaves a section's name above it.
const pictureWide, pictureHigh = 162.0, 215.0

// printSize is the size of a picture in the report, in millimetres: its own, or
// what the page holds of it (0: no picture).
func printSize(data []byte) (w, h float64) {
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
		return 0, 0
	}
	mm := 25.4 / pixelsToInch(data)
	w, h = float64(cfg.Width)*mm, float64(cfg.Height)*mm
	if heldAs(data) >= 5 { // a photo that lies on its side in the file
		w, h = h, w
	}
	scale := min(1, pictureWide/w, pictureHigh/h)
	return w * scale, h * scale
}

// printable is a picture of type ct with a density that xelatex can print, and
// its type then. xelatex works with the picture's own size first, and stops at
// one of more than 5.7 m (a web page of 17000 pixels at 72 to the inch, any
// picture at 1) and at one of nothing. What the file says in other places, as a
// camera does, does not count.
func printable(data []byte, ct string) ([]byte, string) {
	const most = 200 // inches, 5.08 m
	cfg, kind, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return data, ct
	}
	n := pixelsToInch(data)
	if side := float64(max(cfg.Width, cfg.Height)); side > most*n {
		n = math.Ceil(side / most)
	}
	switch kind {
	case "jpeg":
		return jpegOf(data, n), ct
	case "png":
		return pngOf(data, n), ct
	case "gif":
		if n == 72 { // what a GIF is taken for: it has no place to say it
			return data, ct
		}
		if b := gifToPNG(data); b != nil {
			return pngOf(b, n), "image/png"
		}
	}
	return data, ct
}

// upright is a picture as a browser shows it. A phone stores a photo as its
// sensor lies and says in the file how it was held, which LaTeX and Word do not
// read: such a JPEG is turned and written again. Every other picture comes back
// as it is.
func upright(data []byte) []byte {
	held := heldAs(data)
	if held < 2 || held > 8 {
		return data
	}
	defer store.DecodeSlot()()
	img, err := jpeg.Decode(bytes.NewReader(data))
	if err != nil {
		return data
	}
	from, ok := img.(image.RGBA64Image)
	if !ok {
		return data
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	size := image.Rect(0, 0, w, h)
	if held >= 5 {
		size = image.Rect(0, 0, h, w)
	}
	out := image.NewRGBA(size)
	for y := range h {
		for x := range w {
			tx, ty := x, y // where the point goes
			if held == 2 || held == 3 || held == 7 || held == 8 {
				tx = w - 1 - x
			}
			if held == 3 || held == 4 || held == 6 || held == 7 {
				ty = h - 1 - y
			}
			if held >= 5 {
				tx, ty = ty, tx
			}
			out.SetRGBA64(tx, ty, from.RGBA64At(b.Min.X+x, b.Min.Y+y))
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, out, &jpeg.Options{Quality: 92}); err != nil {
		return data
	}
	return jpegOf(buf.Bytes(), pixelsToInch(data))
}

// heldAs is how the camera of a JPEG was held: the orientation in its Exif
// header, 1 (as the picture lies) to 8; 0 without one.
func heldAs(data []byte) int {
	parts, _ := jpegParts(data)
	for _, p := range parts {
		if p[1] != 0xe1 || len(p) < 10 || string(p[4:10]) != "Exif\x00\x00" {
			continue
		}
		t := p[10:] // a TIFF file: its byte order, and where its entries are
		if len(t) < 8 {
			return 0
		}
		var order binary.ByteOrder = binary.BigEndian
		if t[0] == 'I' {
			order = binary.LittleEndian
		}
		at := int64(order.Uint32(t[4:]))
		if at+2 > int64(len(t)) {
			return 0
		}
		rest := t[at+2:]
		for range order.Uint16(t[at:]) {
			if len(rest) < 12 {
				break
			}
			if order.Uint16(rest) == 0x0112 {
				return int(order.Uint16(rest[8:]))
			}
			rest = rest[12:]
		}
		return 0
	}
	return 0
}

// gifToPNG is the first picture of a GIF (nil: it does not decode).
func gifToPNG(data []byte) []byte {
	defer store.DecodeSlot()()
	img, err := gif.Decode(bytes.NewReader(data))
	var b bytes.Buffer
	if err != nil || png.Encode(&b, img) != nil {
		return nil
	}
	return b.Bytes()
}

// jpegOf is the JPEG data with n pixels to the inch. Its JFIF header says so,
// which counts before a camera's; of two the last would count.
func jpegOf(data []byte, n float64) []byte {
	head := []byte("\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x01\x00\x00\x00\x00\x00\x00")
	binary.BigEndian.PutUint16(head[jfifDensity:], uint16(math.Round(n)))
	binary.BigEndian.PutUint16(head[jfifDensity+2:], uint16(math.Round(n)))
	parts, rest := jpegParts(data)
	for _, p := range parts {
		if p[1] != 0xe0 || !bytes.HasPrefix(p[min(4, len(p)):], []byte("JFIF\x00")) {
			head = append(head, p...)
		}
	}
	return append(head, rest...)
}

// jpegParts are the parts of a JPEG behind its first two bytes, each with the
// two bytes it begins with and its length, and the rest from the picture's own
// data on. Stray bytes between two parts are in neither: a decoder passes over
// them too.
func jpegParts(data []byte) (parts [][]byte, rest []byte) {
	if len(data) < 2 || data[0] != 0xff || data[1] != 0xd8 {
		return nil, nil
	}
	rest = data[2:]
	for len(rest) >= 4 && !(rest[0] == 0xff && rest[1] == 0xda) {
		kind, n := rest[1], 2+int(binary.BigEndian.Uint16(rest[2:]))
		switch {
		case rest[0] != 0xff || kind == 0xff || kind == 0:
			rest = rest[1:]
			continue
		case kind >= 0xd0 && kind <= 0xd9: // a mark without a length
			n = 2
		case n < 4 || n > len(rest):
			return parts, rest
		}
		parts, rest = append(parts, rest[:n]), rest[n:]
	}
	return parts, rest
}

// pngOf is the PNG data with n pixels to the inch; 72 is what one without a
// density is taken for.
func pngOf(data []byte, n float64) []byte {
	data = noDensity(data)
	if n == 72 {
		return data
	}
	// the chunk goes after the first, the header, whose data has 13 bytes
	const header = pngSignature + pngAround + 13
	metre := uint32(math.Round(n / 0.0254))
	chunk := append(binary.BigEndian.AppendUint32(nil, 9), "pHYs"...)
	chunk = append(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(chunk, metre), metre), 1)
	chunk = binary.BigEndian.AppendUint32(chunk, crc32.ChecksumIEEE(chunk[4:]))
	return slices.Concat(data[:header], chunk, data[header:])
}

// The place of a JPEG's unit of density and of its value across: the header
// JFIF stands at the start of the file.
const jfifUnit, jfifDensity = 13, 14

func isJFIF(data []byte) bool {
	return len(data) >= 20 && bytes.HasPrefix(data, []byte{0xff, 0xd8, 0xff, 0xe0}) && string(data[6:11]) == "JFIF\x00"
}

// density is the pixels to the inch in the file, across and down, and whether
// it has any.
func density(data []byte) (across, down float64, given bool) {
	if isJFIF(data) {
		unit := map[byte]float64{1: 1, 2: 2.54}[data[jfifUnit]] // to the inch, to the centimetre
		return float64(binary.BigEndian.Uint16(data[jfifDensity:])) * unit, float64(binary.BigEndian.Uint16(data[jfifDensity+2:])) * unit, unit > 0
	}
	// a PNG: its chunks up to the picture's own data
	for rest := data[min(len(data), pngSignature):]; len(rest) >= pngAround; {
		kind, size := string(rest[4:8]), int64(binary.BigEndian.Uint32(rest))
		if size > int64(len(rest)-pngAround) || kind == "IDAT" {
			break
		}
		if kind == "pHYs" && size == 9 && rest[16] == 1 { // to the metre
			return float64(binary.BigEndian.Uint32(rest[8:])) * 0.0254, float64(binary.BigEndian.Uint32(rest[12:])) * 0.0254, true
		}
		rest = rest[pngAround+size:]
	}
	return 0, 0, false
}

// The length of what a PNG begins with, and of what is around a chunk's data:
// its length, its type and its checksum.
const pngSignature, pngAround = 8, 12

// noDensity is the PNG b without its pHYs chunks, the pixels to a metre it was
// saved with.
func noDensity(b []byte) []byte {
	if len(b) < pngSignature {
		return b
	}
	out, rest := bytes.Clone(b[:pngSignature]), b[pngSignature:]
	for len(rest) >= pngAround {
		n := pngAround + int64(binary.BigEndian.Uint32(rest))
		if n > int64(len(rest)) { // no chunk: bytes after the last
			break
		}
		if string(rest[4:8]) != "pHYs" {
			out = append(out, rest[:n]...)
		}
		rest = rest[n:]
	}
	return append(out, rest...)
}
