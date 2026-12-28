package store

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// secret stands in everything of the test pictures that is to go.
const secret = "SECRET"

// jpegPart is one part of a JPEG: its mark, its length and body.
func jpegPart(kind byte, body string) []byte {
	return append([]byte{0xff, kind, byte((len(body) + 2) >> 8), byte(len(body) + 2)}, body...)
}

// tiffHeld is what a camera writes of itself: how it was held, and more behind.
func tiffHeld(held byte, more string) string {
	return "II*\x00\x08\x00\x00\x00" + "\x01\x00" + "\x12\x01\x03\x00\x01\x00\x00\x00" + string([]byte{held, 0, 0, 0}) + "\x00\x00\x00\x00" + more
}

// onlyHeld is all that stays of tiffHeld.
func onlyHeld(held byte) string {
	return "MM\x00*\x00\x00\x00\x08" + "\x00\x01" + "\x01\x12\x00\x03\x00\x00\x00\x01" + string([]byte{0, held, 0, 0}) + "\x00\x00\x00\x00"
}

// colourJPEG is a JPEG as Go writes it, without a header.
func colourJPEG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 40, 24))
	for y := range 24 {
		for x := range 40 {
			img.Set(x, y, color.RGBA{uint8(x * 6), uint8(y * 10), 90, 255})
		}
	}
	var b bytes.Buffer
	if err := jpeg.Encode(&b, img, nil); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// photo is a JPEG with all that cameras and programs write into one, held as a
// camera says it (1 to 8), and what is to be kept of it.
func photo(t *testing.T, held byte) (in, want []byte) {
	t.Helper()
	b := colourJPEG(t)
	in = slices.Concat(b[:2],
		jpegPart(0xe0, "JFIF\x00\x01\x02\x01\x00\x90\x00\x90\x02\x01"+secret), // with a small copy of 2 by 1
		jpegPart(0xe0, "JFXX\x00\x13"+secret),
		jpegPart(0xe1, "Exif\x00\x00"+tiffHeld(held, secret)),
		jpegPart(0xe1, "http://ns.adobe.com/xap/1.0/\x00<x>"+secret+"</x>"),
		jpegPart(0xe2, "ICC_PROFILE\x00\x01\x01colours"),
		jpegPart(0xe2, "MPF\x00"+secret),
		jpegPart(0xeb, "JP"+secret),
		jpegPart(0xed, "Photoshop 3.0\x00"+secret),
		jpegPart(0xee, "Adobe\x00\x64\x00\x00\x00\x00\x01"+secret),
		jpegPart(0xfe, secret),
		b[2:],
		b[:2], jpegPart(0xfe, secret), b[2:]) // a second picture behind the end
	exif := []byte(nil)
	if held >= 2 && held <= 8 {
		exif = jpegPart(0xe1, "Exif\x00\x00"+onlyHeld(held))
	}
	want = slices.Concat(b[:2],
		jpegPart(0xe0, "JFIF\x00\x01\x02\x01\x00\x90\x00\x90\x00\x00"),
		exif,
		jpegPart(0xe2, "ICC_PROFILE\x00\x01\x01colours"),
		jpegPart(0xee, "Adobe\x00\x64\x00\x00\x00\x00\x01"),
		b[2:])
	return in, want
}

func pngPart(kind, data string) []byte {
	b := append(binary.BigEndian.AppendUint32(nil, uint32(len(data))), kind+data...)
	return binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b[4:]))
}

// screenshot is a PNG with all that programs write into one, and what is to be
// kept of it.
func screenshot(t *testing.T, held byte) (in, want []byte) {
	t.Helper()
	b := pngBytes(t, color.White)
	const header = 8 + 12 + 13
	end := len(b) - 12
	keep := slices.Concat(pngPart("gAMA", "\x00\x00\xb1\x8f"), pngPart("iCCP", "colours"), pngPart("pHYs", "\x00\x00\x16\x25\x00\x00\x16\x25\x01"))
	in = slices.Concat(b[:header], keep,
		pngPart("tEXt", "Author\x00"+secret), pngPart("zTXt", "Comment\x00\x00"+secret), pngPart("iTXt", "XML:com.adobe.xmp\x00\x00\x00\x00\x00"+secret),
		pngPart("eXIf", tiffHeld(held, secret)), pngPart("caBX", secret),
		b[header:end], pngPart("tIME", secret+"1"), b[end:],
		[]byte(secret)) // of a longer picture that was written over
	exif := []byte(nil)
	if held >= 2 && held <= 8 {
		exif = pngPart("eXIf", onlyHeld(held))
	}
	return in, slices.Concat(b[:header], keep, exif, b[header:])
}

// blocks is s as the blocks of a GIF have it.
func blocks(s string) string { return string([]byte{byte(len(s))}) + s + "\x00" }

// loop is a GIF of two pictures with what programs write into one, and what is
// to be kept of it.
func loop(t *testing.T) (in, want []byte) {
	t.Helper()
	pal := color.Palette{color.White, color.Black}
	g := &gif.GIF{Delay: []int{5, 5}, Config: image.Config{ColorModel: pal, Width: 4, Height: 4}}
	for range 2 {
		g.Image = append(g.Image, image.NewPaletted(image.Rect(0, 0, 4, 4), pal))
	}
	g.Image[1].Pix[5] = 1
	var buf bytes.Buffer
	if err := gif.EncodeAll(&buf, g); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	at := 13 + 3*2 // behind the table of two colours
	if !bytes.HasPrefix(b[at:], []byte("\x21\xff\x0bNETSCAPE2.0")) {
		t.Fatalf("the test's GIF is not as it was thought: % x", b)
	}
	colours := []byte("\x21\xff\x0bICCRGBG1012" + blocks("colours"))
	in = slices.Concat(b[:at], []byte("\x21\xfe"+blocks(secret)), []byte("\x21\xff\x0bXMP DataXMP"+blocks(secret)), colours, b[at:], []byte(secret))
	return in, slices.Concat(b[:at], colours, b[at:])
}

// A picture loses what the camera or a program wrote into it and keeps what it
// needs to look the same. Its own data is not written again.
func TestPictureWithoutItsDetails(t *testing.T) {
	type pair struct{ in, want []byte }
	of := func(in, want []byte) pair { return pair{in, want} }
	progressive, err := base64.StdEncoding.DecodeString("/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDABsSFBcUERsXFhceHBsgKEIrKCUlKFE6PTBCYFVlZF9VXVtqeJmBanGQc1tdhbWGkJ6jq62rZ4C8ybqmx5moq6T/2wBDARweHigjKE4rK06kbl1upKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKT/wgARCAAIAAgDAREAAhEBAxEB/8QAFAABAAAAAAAAAAAAAAAAAAAABP/EABQBAQAAAAAAAAAAAAAAAAAAAAP/2gAMAwEAAhADEAAAASM//8QAFRABAQAAAAAAAAAAAAAAAAAAABH/2gAIAQEAAQUCr//EABURAQEAAAAAAAAAAAAAAAAAAAAT/9oACAEDAQE/AbP/xAAVEQEBAAAAAAAAAAAAAAAAAAAAE//aAAgBAgEBPwGD/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQAGPwJ//8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPyF//9oADAMBAAIAAwAAABA//8QAFREBAQAAAAAAAAAAAAAAAAAAAHH/2gAIAQMBAT8Qt//EABURAQEAAAAAAAAAAAAAAAAAAABx/9oACAECAQE/EJf/xAAVEAEBAAAAAAAAAAAAAAAAAAAAcf/aAAgBAQABPxCn/9k=")
	if err != nil {
		t.Fatal(err)
	}
	plain := colourJPEG(t)
	second := bytes.LastIndex(progressive, []byte{0xff, 0xda}) // of its scans
	small := bytes.LastIndex(plain, []byte{0xff, 0xd9})
	white, round := pngBytes(t, color.White), gifBytes(t)
	end := len(round) - 1
	cases := map[string]pair{
		"a photo":                   of(photo(t, 1)),
		"a photo held upright":      of(photo(t, 6)),
		"held as no camera is":      of(photo(t, 9)),
		"a screenshot":              of(screenshot(t, 1)),
		"a screenshot that lies":    of(screenshot(t, 8)),
		"a GIF":                     of(loop(t)),
		"a JPEG without any":        {plain, plain},
		"a progressive one":         {progressive, progressive},
		"between two scans":         {slices.Concat(progressive[:second], jpegPart(0xfe, secret), progressive[second:], []byte(secret)), progressive},
		"right before the end":      {slices.Concat(plain[:small], jpegPart(0xfe, secret), plain[small:]), plain},
		"a JPEG without its end":    {slices.Concat(plain[:2], jpegPart(0xfe, secret), plain[2:small]), plain[:small]},
		"filled up before a mark":   {slices.Concat(plain[:small], []byte{0xff, 0xff}, plain[small:]), slices.Concat(plain[:small], []byte{0xff, 0xff}, plain[small:])},
		"a PNG without any":         {pngBytes(t, color.White), pngBytes(t, color.White)},
		"a GIF without any":         {gifBytes(t), gifBytes(t)},
		"a text":                    {[]byte("Author: " + secret), []byte("Author: " + secret)},
		"the start of a JPEG alone": {[]byte("\xff\xd8\xff\xe0 and no more"), []byte("\xff\xd8\xff\xe0 and no more")},
		"the start of a PNG alone":  {[]byte("\x89PNG\r\n\x1a\n and no more of it"), []byte("\x89PNG\r\n\x1a\n and no more of it")},
		"the start of a GIF alone":  {[]byte("GIF89a net"), []byte("GIF89a net")},
		"a GIF without a picture":   {slices.Concat(gifBytes(t)[:13], []byte("odd")), slices.Concat(gifBytes(t)[:13], []byte("odd"))},
		// a decoder reads these to the place where they are odd, or past it
		"a GIF with a stray byte":     {slices.Concat(round[:end], []byte("\x00;"+secret)), round[:end]},
		"a GIF without its end":       {slices.Concat(round[:end], []byte(secret)), round[:end]},
		"a comment of no length":      {slices.Concat(plain[:2], []byte{0xff, 0xfe, 0, 0}, jpegPart(0xfe, secret), plain[2:]), plain},
		"a mark that says nothing":    {slices.Concat(plain[:2], []byte{0xff, 0x01, 0xff, 0xd3}, jpegPart(0xfe, secret), plain[2:]), plain},
		"a PNG with a part before it": {slices.Concat(white[:8], pngPart("CgBI", "\x50\x00\x20\x02"), pngPart("tEXt", secret), white[8:]), slices.Concat(white[:8], pngPart("CgBI", "\x50\x00\x20\x02"), white[8:])},
	}
	for name, c := range cases {
		was := bytes.Clone(c.in)
		got := barePicture(c.in)
		if !bytes.Equal(got, c.want) {
			t.Errorf("%s:\n got %.300q\nwant %.300q", name, got, c.want)
		}
		if !bytes.Equal(c.in, was) {
			t.Errorf("%s: what came in is changed", name)
		}
		if again := barePicture(got); !bytes.Equal(again, got) {
			t.Errorf("%s: the second time it is another one: %.300q", name, again)
		}
	}
	for held := range byte(10) {
		want := int(held)
		if held < 2 || held > 8 {
			want = 0
		}
		in, _ := photo(t, held)
		if was, got := HeldAs(in), HeldAs(barePicture(in)); was != int(held) || got != want {
			t.Errorf("held as %d, then as %d; want %d", was, got, want)
		}
	}
}

// A file that is cut off or lies about its lengths stops nothing, and what can
// be read of it is still without the details.
func TestOddPictureWithoutItsDetails(t *testing.T) {
	shot, _ := photo(t, 6)
	screen, _ := screenshot(t, 6)
	round, _ := loop(t)
	for kind, in := range map[string][]byte{"JPEG": shot, "PNG": screen, "GIF": round} {
		for n := range len(in) {
			barePicture(in[:n])
			lying := bytes.Clone(in)
			lying[n] ^= 0xff
			barePicture(lying)
			lying[n] = 0xff
			barePicture(lying)
		}
		if got := barePicture(in[:len(in)*3/4]); bytes.Contains(got, []byte(secret)) {
			t.Errorf("a cut %s: %.300q", kind, got)
		}
	}
	data := bytes.LastIndex(shot[:len(shot)/2], []byte{0xff, 0xda})
	if got := barePicture(shot[:data+40]); bytes.Contains(got, []byte(secret)) || !bytes.HasSuffix(got, shot[data:data+40]) {
		t.Errorf("a photo that is cut in its data: %.300q", got)
	}
}

// A file made of nothing but tiny parts takes no more memory than its copy: a
// list of them would be many times as large as the file.
func TestPictureOfManyPartsWithoutItsDetails(t *testing.T) {
	const n = 200_000
	scan := []byte{0xff, 0xda, 0, 2}
	for name, in := range map[string][]byte{
		"marks":          slices.Concat([]byte{0xff, 0xd8}, bytes.Repeat([]byte{0xff, 0xd0}, n), scan),
		"empty comments": slices.Concat([]byte{0xff, 0xd8}, bytes.Repeat([]byte{0xff, 0xfe, 0, 2}, n), scan),
		"empty tables":   slices.Concat([]byte{0xff, 0xd8}, bytes.Repeat([]byte{0xff, 0xdb, 0, 2}, n), scan),
		"scans":          slices.Concat([]byte{0xff, 0xd8}, bytes.Repeat(scan, n)),
		"PNG parts":      slices.Concat(pngBytes(t, color.White)[:33], bytes.Repeat(pngPart("tEXt", ""), n)),
		"GIF comments":   slices.Concat(gifBytes(t)[:13], bytes.Repeat([]byte{0x21, 0xfe, 0}, n)),
	} {
		if got := testing.AllocsPerRun(1, func() { barePicture(in) }); got > 10 {
			t.Errorf("%s: %v allocations", name, got)
		}
	}
}

// Every way a picture gets in is without its details: added to a finding and to
// the report, and as the redacted copy of either.
func TestStoredPictureHasNoDetails(t *testing.T) {
	s, dir := withEngagement(t)
	f, err := s.CreateFinding(eng, "XSS", alice)
	if err != nil {
		t.Fatal(err)
	}
	shot, bareShot := photo(t, 6)
	screen, bareScreen := screenshot(t, 1)
	round, bareRound := loop(t)
	finding := filepath.Join(dir, "engagements", eng, "findings", f.Dir, "attachments")
	report := filepath.Join(reportDir(dir), "attachments")
	stored := func(what, folder, name string, want []byte) {
		t.Helper()
		if b, err := os.ReadFile(filepath.Join(folder, name)); err != nil || !bytes.Equal(b, want) {
			t.Errorf("%s: %v, %.300q", what, err, b)
		}
	}
	for _, c := range []struct {
		name     string
		in, want []byte
	}{{"photo.jpg", shot, bareShot}, {"screen.png", screen, bareScreen}, {"loop.gif", round, bareRound}} {
		if _, err := s.AddFile(eng, f.Dir, c.name, bytes.NewReader(c.in), m17Pen); err != nil {
			t.Fatal(err)
		}
		stored("added to a finding", finding, c.name, c.want)
		if _, err := s.AddReportAttachment(eng, c.name, c.in, m17Pen); err != nil {
			t.Fatal(err)
		}
		stored("added to the report", report, c.name, c.want)
	}

	// what was drawn over it is stored without them too, and sending the same
	// file again is no change
	head := ""
	for range 2 {
		if err := s.ReplaceAttachment(eng, f.Dir, "photo.jpg", screen, m17Pen); err != nil {
			t.Fatal(err)
		}
		stored("redacted in a finding", finding, "photo.jpg", bareScreen)
		if err := s.RedactReportAttachment(eng, "photo.jpg", "", screen, m17Pen); err != nil {
			t.Fatal(err)
		}
		stored("redacted in the report", report, "photo.jpg", bareScreen)
		if now := last(t, dir, "%H"); head != "" && now != head {
			t.Errorf("a commit for the same copy: %s", last(t, dir, "%s"))
		} else {
			head = now
		}
	}

	// a text that has the words of a picture's details stays as it is
	text := []byte("tEXt Author " + secret + "\n")
	if _, err := s.AddFile(eng, f.Dir, "notes.txt", bytes.NewReader(text), m17Pen); err != nil {
		t.Fatal(err)
	}
	stored("a text", finding, "notes.txt", text)
}
