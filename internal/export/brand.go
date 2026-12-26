package export

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"image/png"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/store"
)

// Brand is how a firm's report looks: .yars/brands/<id>.yaml and, beside
// it, the logo <id>.png. The zero Brand is YARS's own report.
type Brand struct {
	ID             string `yaml:"-"`
	Name           string `yaml:"name"`
	Cover          string `yaml:"cover"`          // "#RRGGBB"
	Accent         string `yaml:"accent"`         // "#RRGGBB"
	Classification string `yaml:"classification"` // "" prints none
	// omitempty: a save writes no key for what a report has without it
	Language   string `yaml:"language,omitempty"`    // "" is English
	DateFormat string `yaml:"date_format,omitempty"` // "" is YYYY-MM-DD
	// PagePerFinding is false when the findings follow each other; nil is true
	PagePerFinding *bool  `yaml:"page_per_finding,omitempty"`
	Logo           []byte `yaml:"-"` // PNG, nil: the name is printed
	Words          Words  `yaml:"-"` // of Language, nil for English
}

// DefaultBrand is the brand of an engagement that names none.
const DefaultBrand = "default"

// MaxLogo is the largest logo file: every report carries it.
const MaxLogo = 1 << 20

// BrandsDir is where a data folder keeps its brands.
func BrandsDir(dataDir string) string { return filepath.Join(dataDir, ".yars", "brands") }

// title is the name the report prints.
func (b Brand) title() string {
	if b.ID == "" {
		return "YARS"
	}
	return b.Name
}

// class is the classification the PDF prints ("" for none).
func (b Brand) class() string {
	if b.ID == "" {
		return "CONFIDENTIAL"
	}
	return b.Classification
}

// OwnPages reports whether each finding starts a page.
func (b Brand) OwnPages() bool { return b.PagePerFinding == nil || *b.PagePerFinding }

// ParseBrand reads one brand file (<id>.yaml), without its logo. An error names
// the key it is about.
func ParseBrand(file string, b []byte) (Brand, error) {
	id, ok := strings.CutSuffix(file, ".yaml")
	if !ok || !IDRe.MatchString(id) {
		return Brand{}, errors.New("brand ids are lowercase letters, digits, - and _ (the file is <id>.yaml)")
	}
	out := Brand{ID: id}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&out); err != nil && !errors.Is(err, io.EOF) { // an empty file has no name
		return Brand{}, err
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return Brand{}, errors.New("a brand file is one YAML document")
	}
	if out.Name, ok = oneLine(out.Name, 60); !ok || out.Name == "" {
		return Brand{}, errors.New("name: one line of 1 to 60 characters")
	}
	var err error
	if out.Cover, err = colour("cover", out.Cover); err != nil {
		return Brand{}, err
	}
	if out.Accent, err = colour("accent", out.Accent); err != nil {
		return Brand{}, err
	}
	if out.Classification, ok = oneLine(out.Classification, 40); !ok {
		return Brand{}, errors.New("classification: one line of at most 40 characters")
	}
	if out.Language = strings.TrimSpace(out.Language); out.Language == englishCode {
		out.Language = ""
	} else if out.Language != "" && !languageRe.MatchString(out.Language) {
		return Brand{}, errors.New("language: a code like de or pt-br")
	}
	if out.DateFormat = strings.TrimSpace(out.DateFormat); out.DateFormat == DateFormats[0] {
		out.DateFormat = ""
	} else if out.DateFormat != "" && !slices.Contains(DateFormats, out.DateFormat) {
		return Brand{}, errors.New("date_format: one of " + strings.Join(DateFormats, ", "))
	}
	if out.OwnPages() {
		out.PagePerFinding = nil
	}
	return out, nil
}

// oneLine is s without spaces at its ends, and whether it is one line of at
// most max characters.
func oneLine(s string, max int) (string, bool) {
	s = strings.TrimSpace(s)
	return s, !strings.ContainsFunc(s, unicode.IsControl) && utf8.RuneCountInString(s) <= max
}

var hexColour = regexp.MustCompile(`^#?[0-9A-Fa-f]{6}$`)

// colour is the value of key as a brand keeps it: # and six upper case hex
// digits.
func colour(key, s string) (string, error) {
	switch s = strings.TrimSpace(s); {
	case s == "": // not written, or an unquoted #102A43: a YAML comment
		return "", errors.New(key + `: write it in quotes, like "#102A43"`)
	case !hexColour.MatchString(s):
		return "", errors.New(key + `: six hex digits, like "#102A43"`)
	}
	return "#" + strings.ToUpper(strings.TrimPrefix(s, "#")), nil
}

// maxLogoSide is the longest side of a logo in pixels: xelatex takes none much
// longer than 16000.
const maxLogoSide = 4096

var errLogo = errors.New("logo: cannot be read as a PNG")

// checkLogoHeader accepts a PNG of at most MaxLogo bytes and maxLogoSide by
// what its header says.
func checkLogoHeader(b []byte) error {
	if len(b) > MaxLogo {
		return fmt.Errorf("logo: at most %d MB", MaxLogo>>20)
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(b))
	if err != nil {
		return errLogo
	}
	if max(cfg.Width, cfg.Height) > maxLogoSide {
		return fmt.Errorf("logo: at most %d pixels on a side", maxLogoSide)
	}
	return nil
}

// CheckLogo accepts a logo: a whole PNG within the limits of checkLogoHeader.
// The header is read before the picture is decoded: a file of a few kilobytes
// can claim gigabytes of pixels.
func CheckLogo(b []byte) error {
	if err := checkLogoHeader(b); err != nil {
		return err
	}
	release := store.DecodeSlot()
	defer release()
	if _, err := png.Decode(bytes.NewReader(b)); err != nil {
		return errLogo
	}
	return nil
}

// readBrand reads brand id in dir: its file and, when there is one, its logo,
// which check accepts. An error begins with the name of the file it is about;
// it is an fs.ErrNotExist only when there is no <id>.yaml.
func readBrand(dir, id string, check func([]byte) error) (Brand, error) {
	file := id + ".yaml"
	data, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		return Brand{}, fmt.Errorf("%s: %w", file, err)
	}
	b, err := ParseBrand(file, data)
	if err != nil {
		return Brand{}, fmt.Errorf("%s: %w", file, err)
	}
	logo, err := os.ReadFile(filepath.Join(dir, id+".png"))
	if errors.Is(err, fs.ErrNotExist) {
		return b, nil
	}
	if err == nil {
		err = check(logo)
	}
	if err != nil {
		return Brand{}, fmt.Errorf("%s.png: %w", id, err)
	}
	b.Logo = logo
	return b, nil
}

// LoadBrands reads every brand in dir, by name; a file that is no good, and a
// logo without its brand, is returned as an error that begins with the file's
// name. Of a logo only the header is checked (OpenBrand and CheckLogo decode
// it, up to 128 MB of memory for one), and a brand's language is not opened
// (LoadLanguages reads them all).
func LoadBrands(dir string) ([]Brand, []error) {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, []error{err}
	}
	var out []Brand
	var errs []error
	for _, e := range ents {
		if id, ok := strings.CutSuffix(e.Name(), ".yaml"); ok {
			b, err := readBrand(dir, id, checkLogoHeader)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			out = append(out, b)
		} else if id, ok := strings.CutSuffix(e.Name(), ".png"); ok {
			if _, err := os.Stat(filepath.Join(dir, id+".yaml")); err != nil {
				errs = append(errs, fmt.Errorf("%s: there is no %s.yaml", e.Name(), id))
			}
		}
	}
	slices.SortFunc(out, func(a, b Brand) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.ID, b.ID))
	})
	return out, errs
}

// OpenBrand is the brand id in dir that a report prints, with the words of its
// language; "" is the brand "default", or YARS's own report without one. A
// brand that is named but missing, and one that is broken, is an error: a report
// never goes out with another firm's cover, nor in another language.
func OpenBrand(dir, id string) (Brand, error) {
	b, err := ReadBrand(dir, id)
	if err != nil {
		return Brand{}, err
	}
	return b.withWords(dir)
}

// ReadBrand is OpenBrand without the language: a brand whose language is gone
// can still be read, and so be put right. The id is checked before a path is
// made of it: an engagement.yaml may hold any.
func ReadBrand(dir, id string) (Brand, error) {
	if id != "" && !IDRe.MatchString(id) {
		return Brand{}, fmt.Errorf("brand %q is not the id of a brand", id)
	}
	name := cmp.Or(id, DefaultBrand)
	b, err := readBrand(dir, name, CheckLogo)
	switch {
	case errors.Is(err, fs.ErrNotExist) && id == "":
		return Brand{}, nil
	case errors.Is(err, fs.ErrNotExist):
		return Brand{}, fmt.Errorf("brand %s: .yars/brands/%s.yaml not found", id, id)
	case err != nil:
		return Brand{}, fmt.Errorf("brand %s: %w", name, err)
	}
	return b, nil
}

// Palette is the brand's colours and those worked out from them, six upper
// case hex digits each.
type Palette struct {
	Cover, Accent string // the brand's own
	Text          string // on the cover
	Faint         string // on the cover, less strong: labels, the subtitle
	Rule          string // a thin line on the cover
	Mark          string // the name and the classification on the cover
	Ink           string // headings on white paper, and the box of a CVSS score
}

// minContrast is what text needs to be read (WCAG AA).
const minContrast = 4.5

// Palette works out the colours of the brand's report so that its text can
// be read whatever two colours the brand has. The zero Brand has none: the
// theme keeps its own.
func (b Brand) Palette() Palette {
	if b.ID == "" {
		return Palette{}
	}
	cover, accent := rgbOf(b.Cover), rgbOf(b.Accent)
	white := rgb{255, 255, 255}
	// on any cover one of the two has that contrast
	text := white
	if contrast(white, cover) < minContrast {
		text = rgb{}
	}
	or := func(c, on, other rgb) rgb {
		if contrast(c, on) < minContrast {
			return other
		}
		return c
	}
	return Palette{
		Cover: cover.String(), Accent: accent.String(), Text: text.String(),
		Faint: or(mix(text, cover, 0.75), cover, text).String(),
		Rule:  mix(text, cover, 0.25).String(),
		Mark:  or(accent, cover, text).String(),
		Ink:   or(cover, white, rgbOf("0F172A")).String(),
	}
}

type rgb [3]uint8

// rgbOf reads a colour a brand keeps ("#RRGGBB") or a palette holds.
func rgbOf(hex string) rgb {
	n, _ := strconv.ParseUint(strings.TrimPrefix(hex, "#"), 16, 24)
	return rgb{uint8(n >> 16), uint8(n >> 8), uint8(n)}
}

func (c rgb) String() string { return fmt.Sprintf("%02X%02X%02X", c[0], c[1], c[2]) }

// mix lays part (0 to 1) of c over the colour under it.
func mix(c, under rgb, part float64) rgb {
	var out rgb
	for i := range out {
		out[i] = uint8(math.Round(part*float64(c[i]) + (1-part)*float64(under[i])))
	}
	return out
}

// contrast is the WCAG contrast ratio of two colours, 1 to 21.
func contrast(a, b rgb) float64 {
	la, lb := a.luminance(), b.luminance()
	return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)
}

// luminance is the WCAG relative luminance, 0 (black) to 1 (white).
func (c rgb) luminance() float64 {
	var sum float64
	for i, share := range [3]float64{0.2126, 0.7152, 0.0722} {
		v := float64(c[i]) / 255
		if v <= 0.04045 {
			v /= 12.92
		} else {
			v = math.Pow((v+0.055)/1.055, 2.4)
		}
		sum += share * v
	}
	return sum
}
