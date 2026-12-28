package store

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"net/http"
	"slices"
)

// storedPicture is data as it is kept: a BMP or WebP picture as a PNG (PNGOf),
// and every picture without its details (barePicture). Any other file comes
// back as it is.
func storedPicture(data []byte) ([]byte, error) {
	data, _, err := PNGOf(data)
	if err != nil {
		return nil, err
	}
	return barePicture(data), nil
}

// barePicture is a PNG, JPEG or GIF without what a camera or a program wrote
// into it beside the picture: the place, the time, the author, the device, a
// small copy from before it was cropped, and whatever stands behind its end,
// where some programs leave the rest of the picture they wrote over. The
// picture's own data is copied, not written again, and what it needs to look
// the same stays: how the camera was held, the colour profile and the pixels to
// the inch. Other data comes back as it is, and so does a file that has the
// start of a picture and no more that can be read.
func barePicture(data []byte) []byte {
	switch http.DetectContentType(data) {
	case "image/jpeg":
		return bareJPEG(data)
	case "image/png":
		return barePNG(data)
	case "image/gif":
		return bareGIF(data)
	}
	return data
}

func bareJPEG(data []byte) []byte {
	out := append(make([]byte, 0, len(data)), data[:2]...)
	held, seen := HeldAs(data), false
	p, rest := JPEGPart(data[2:])
	for ; p != nil || isScan(rest); p, rest = JPEGPart(rest) {
		if p == nil { // the picture can come in several scans, with parts between them
			n := scanLen(rest)
			out, rest, seen = append(out, rest[:n]...), rest[n:], true
			continue
		}
		if held >= 2 && held <= 8 && isExif(p) {
			tiff := tiffOf(held)
			out = append(out, 0xff, 0xe1, 0, byte(exifHead-2+len(tiff)))
			out = append(append(out, p[4:exifHead]...), tiff...)
			held = 0 // the first such part is the one that counts
		}
		out = append(out, barePart(p)...)
		if p[1] == jpegEnd {
			break
		}
	}
	if !seen {
		return data
	}
	return out
}

// barePart is what stays of one part of a JPEG: all of those a decoder needs,
// and of the others, which programs may use as they like, the three that say
// how the picture is to be shown.
func barePart(p []byte) []byte {
	kind, body := p[1], p[min(4, len(p)):]
	first := func(n int) []byte {
		c := bytes.Clone(p[:n])
		binary.BigEndian.PutUint16(c[2:], uint16(n-2))
		return c
	}
	switch {
	case kind < 0xe0 || kind > 0xef && kind != 0xfe: // 0xfe is a comment
		return p
	case kind == 0xe0 && bytes.HasPrefix(body, []byte("JFIF\x00")) && len(p) >= 18: // the pixels to the inch
		c := first(18)
		c[16], c[17] = 0, 0 // the size of the small copy that stood behind
		return c
	case kind == 0xe2 && bytes.HasPrefix(body, []byte("ICC_PROFILE\x00")):
		return p
	case kind == 0xee && bytes.HasPrefix(body, []byte("Adobe")) && len(p) >= 16: // how the colours are written
		return first(16)
	}
	return nil
}

// scanLen is how long the scan is that a JPEG's data b begins with: up to the
// next mark. In the data a 0xff has a zero or the number of a restart behind it.
func scanLen(b []byte) int {
	if len(b) < 4 {
		return len(b)
	}
	for at := 2 + int(binary.BigEndian.Uint16(b[2:])); at < len(b); at++ {
		i := bytes.IndexByte(b[at:], 0xff)
		if i < 0 || at+i+1 >= len(b) {
			break
		}
		at += i
		if next := b[at+1]; next >= 0xc0 && next != 0xff && (next < 0xd0 || next > 0xd7) {
			return at
		}
	}
	return len(b)
}

// pngKept are the parts of a PNG that stay beside those a decoder needs, whose
// names begin with a capital: its colours, its clear places, its pixels to the
// metre and its other pictures when it moves.
var pngKept = []string{"tRNS", "gAMA", "cHRM", "sRGB", "iCCP", "sBIT", "bKGD", "pHYs", "cICP", "mDCV", "cLLI", "acTL", "fcTL", "fdAT"}

func barePNG(data []byte) []byte {
	// the signature, and what is around the data of a part: its length and its
	// name before it, its checksum behind
	const signature, name, around = 8, 4, 12
	out := append(make([]byte, 0, len(data)), data[:signature]...)
	seen := false // the part that every picture has
	for rest := data[signature:]; len(rest) >= around; {
		n := min(around+int64(binary.BigEndian.Uint32(rest)), int64(len(rest))) // the last may be cut off
		p, kind := rest[:n], string(rest[name:name+4])
		rest = rest[n:]
		seen = seen || kind == "IHDR"
		if kind == "IEND" {
			out = append(out, p...)
			break
		}
		switch {
		case kind == "eXIf":
			if held := heldIn(p[name+4:]); held >= 2 && held <= 8 {
				tiff := tiffOf(held)
				part := append(append(binary.BigEndian.AppendUint32(nil, uint32(len(tiff))), kind...), tiff...)
				out = append(out, binary.BigEndian.AppendUint32(part, crc32.ChecksumIEEE(part[name:]))...)
			}
		case kind[0] >= 'A' && kind[0] <= 'Z', slices.Contains(pngKept, kind):
			out = append(out, p...)
		}
	}
	if !seen {
		return data
	}
	return out
}

// gifKept are the programs' parts of a GIF that stay: how often it plays, and
// its colour profile.
var gifKept = []string{"NETSCAPE2.0", "ANIMEXTS1.0", "ICCRGBG1012"}

func bareGIF(data []byte) []byte {
	table := func(flags byte) int { // how long the table of colours is that flags speak of
		if flags&0x80 == 0 {
			return 0
		}
		return 3 << (flags&7 + 1)
	}
	if len(data) < 13 || 13+table(data[10]) > len(data) {
		return data
	}
	at := 13 + table(data[10])
	out := append(make([]byte, 0, len(data)), data[:at]...)
	seen := false // a picture
	for at < len(data) {
		from, stays := at, true
		switch data[at] {
		case 0x3b: // the end
			return append(out, data[at])
		case 0x2c: // a picture: its place, its colours, and how its data is packed
			if at+10 > len(data) {
				return append(out, data[at:]...)
			}
			at, seen = at+10+table(data[at+9])+1, true
		case 0x21:
			if at+2 > len(data) {
				return out
			}
			switch data[at+1] {
			case 0xf9, 0x01: // how the next picture is shown; a text as a picture
			case 0xff:
				stays = at+14 <= len(data) && slices.Contains(gifKept, string(data[at+3:at+14]))
			default: // 0xfe is a comment
				stays = false
			}
			at += 2
		default: // a browser stops here too, and shows the pictures it has
			if !seen {
				return data
			}
			return out
		}
		for at < len(data) && data[at] != 0 { // its data, in blocks with their length before them
			at += 1 + int(data[at])
		}
		at = min(at+1, len(data))
		if stays {
			out = append(out, data[from:at]...)
		}
	}
	return out
}

// tiffOf is the Exif of a picture that says how the camera was held (heldIn)
// and nothing else.
func tiffOf(held int) []byte {
	return []byte{'M', 'M', 0, 42, 0, 0, 0, 8, 0, 1, 0x01, 0x12, 0, 3, 0, 0, 0, 1, 0, byte(held), 0, 0, 0, 0, 0, 0}
}

// HeldAs is how the camera of a JPEG was held: the orientation in its Exif
// header, 1 (as the picture lies) to 8; 0 without one.
func HeldAs(data []byte) int {
	if !bytes.HasPrefix(data, []byte{0xff, 0xd8}) {
		return 0
	}
	for p, rest := JPEGPart(data[2:]); p != nil; p, rest = JPEGPart(rest) {
		if isExif(p) {
			return heldIn(p[exifHead:])
		}
	}
	return 0
}

// exifHead is how long the start of a JPEG's Exif part is: its mark, its
// length and its name.
const exifHead = 10

func isExif(part []byte) bool {
	return part[1] == 0xe1 && len(part) >= exifHead && string(part[4:exifHead]) == "Exif\x00\x00"
}

// heldIn is the orientation in t, the TIFF file that Exif is: its byte order,
// and where its entries are.
func heldIn(t []byte) int {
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

// JPEGPart is the first part of b, which is a JPEG behind its first two bytes
// or behind another part: the part with its mark and its length, and the rest
// behind it. There is none (nil) where the picture's own data begins, which is
// the rest then, and where nothing more can be read. Stray bytes before a part
// and marks that say nothing there are in neither: a decoder passes over them
// too.
func JPEGPart(b []byte) (part, rest []byte) {
	for len(b) >= 2 && !isScan(b) {
		kind := b[1]
		switch {
		case b[0] != 0xff || kind == 0xff || kind == 0:
			b = b[1:]
		case kind == 0x01 || kind >= 0xd0 && kind <= 0xd8:
			b = b[2:]
		case kind == jpegEnd: // without a length
			return b[:2], b[2:]
		case len(b) < 4:
			return nil, b
		default:
			n := max(4, 2+int(binary.BigEndian.Uint16(b[2:]))) // the length counts itself
			if n > len(b) {
				return nil, b
			}
			return b[:n], b[n:]
		}
	}
	return nil, b
}

// jpegEnd is the mark at the end of a JPEG.
const jpegEnd = 0xd9

// isScan reports whether the data of a JPEG's picture begins at b.
func isScan(b []byte) bool { return len(b) >= 2 && b[0] == 0xff && b[1] == 0xda }
