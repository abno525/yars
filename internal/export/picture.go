package export

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"image"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/finding"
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
	name := fmt.Sprintf("picture-%d.%s", p.n, strings.TrimPrefix(ct, "image/"))
	if err := os.WriteFile(filepath.Join(p.dir, name), printable(data), 0o600); err != nil && p.err == nil {
		p.err = err
	}
	return name
}

// pixelsToInch is how many pixels to the inch a PNG or a JPEG says it has: 72,
// as pandoc and xelatex take it, when it says nothing or what no picture has.
func pixelsToInch(data []byte) float64 {
	if n, _ := density(data); n >= 36 && n <= 4800 {
		return n
	}
	return 72
}

// printable is the picture with a density that xelatex can print: it works
// with the picture's own size first, and stops at one of more than 5.7 m (a web
// page of 17000 pixels at 72 to the inch, any picture at 1).
func printable(data []byte) []byte {
	const most = 200 // inches, 5.08 m
	cfg, kind, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || kind == "gif" {
		return data
	}
	n := pixelsToInch(data)
	if side := float64(max(cfg.Width, cfg.Height)); side > most*n {
		n = math.Ceil(side / most)
	}
	if is, given := density(data); is == n || !given && n == 72 {
		return data
	}
	if kind == "jpeg" {
		if !isJFIF(data) { // the header goes after the two bytes a JPEG begins with
			data = slices.Concat(data[:2], []byte("\xff\xe0\x00\x10JFIF\x00\x01\x01\x01\x00\x00\x00\x00\x00\x00"), data[2:])
		}
		data = bytes.Clone(data)
		data[jfifUnit] = 1
		binary.BigEndian.PutUint16(data[jfifDensity:], uint16(n))
		binary.BigEndian.PutUint16(data[jfifDensity+2:], uint16(n))
		return data
	}
	// the chunk goes after the first, the header, whose data has 13 bytes
	const header = pngSignature + pngAround + 13
	data = noDensity(data)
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

// density is the pixels to the inch in the file, and whether it has any.
func density(data []byte) (n float64, given bool) {
	if isJFIF(data) {
		n := float64(binary.BigEndian.Uint16(data[jfifDensity:]))
		switch data[jfifUnit] {
		case 1:
			return n, true
		case 2: // to the centimetre
			return n * 2.54, true
		}
		return 0, false
	}
	// a PNG: its chunks up to the picture's own data
	for rest := data[min(len(data), pngSignature):]; len(rest) >= pngAround; {
		kind, size := string(rest[4:8]), int64(binary.BigEndian.Uint32(rest))
		if size > int64(len(rest)-pngAround) || kind == "IDAT" {
			break
		}
		if kind == "pHYs" && size == 9 && rest[16] == 1 { // to the metre
			return float64(binary.BigEndian.Uint32(rest[8:])) * 0.0254, true
		}
		rest = rest[pngAround+size:]
	}
	return 0, false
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
