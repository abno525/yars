package export

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/store"
)

// Language is a language of reports: .yars/languages/<code>.yaml, the texts of
// the fixed words by key. English is built in and has no file.
type Language struct {
	Code  string
	Words Words
}

// english's code, which a brand does not keep and no file has.
const englishCode = "en"

// languageRe is the form of a language's code: de, pt-br.
var languageRe = regexp.MustCompile(`^[a-z]{2,3}(-[a-z0-9]{2,8})?$`)

// wordRe is the form of a word's key.
var wordRe = regexp.MustCompile(`^[a-z0-9]+(\.[a-z0-9]+)*$`)

// maxLanguage is the largest language file, and maxWord the longest word in it.
// Two kinds of words have a limit of their own: a severity, which stands in a tag
// 18 mm wide, and those of a version (issue.*), which share one line at the top of
// each page with the classification and the engagement's name.
const (
	maxLanguage   = 64 << 10
	maxWord       = 80
	maxWordOfTag  = 12
	maxWordOfHead = 20
)

// DateFormats are the formats a brand can have, the first one without its key.
// They have numbers only: the names of months would need forms and orders of
// their own in each language.
var DateFormats = []string{"YYYY-MM-DD", "DD.MM.YYYY", "DD/MM/YYYY", "MM/DD/YYYY"}

var dateLayout = strings.NewReplacer("YYYY", "2006", "MM", "01", "DD", "02")

// date is a date (YYYY-MM-DD) as the brand writes it. What is no such date
// stays as it is: an old engagement.yaml may hold any text.
func (b Brand) date(iso string) string {
	d, err := time.Parse(time.DateOnly, iso)
	if err != nil || b.DateFormat == "" {
		return iso
	}
	return d.Format(dateLayout.Replace(b.DateFormat))
}

// LanguagesDir is where a data folder keeps its languages.
func LanguagesDir(dataDir string) string { return filepath.Join(dataDir, ".yars", "languages") }

// ParseLanguage reads one language file (<code>.yaml); an upload and a git push
// of one are held to the same checks. An error names the key it is about.
func ParseLanguage(file string, b []byte) (Words, error) {
	code, ok := strings.CutSuffix(file, ".yaml")
	switch {
	case !ok || !languageRe.MatchString(code):
		return nil, errors.New("language files are <code>.yaml, like de.yaml or pt-br.yaml")
	case code == englishCode:
		return nil, errors.New("en is built in")
	case len(b) > maxLanguage:
		return nil, fmt.Errorf("at most %d KB", maxLanguage>>10)
	}
	out := Words{}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&out); err != nil && !errors.Is(err, io.EOF) { // an empty file has no word
		return nil, err
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("a language file is one YAML document")
	}
	for _, k := range slices.Sorted(maps.Keys(out)) {
		if english[k] == "" {
			if !wordRe.MatchString(string(k)) {
				return nil, fmt.Errorf("%q: there is no such word", string(k))
			}
			return nil, fmt.Errorf("%s: there is no such word", k)
		}
		most := maxWord
		switch {
		case strings.HasPrefix(string(k), severityPrefix):
			most = maxWordOfTag
		case strings.HasPrefix(string(k), issuePrefix):
			most = maxWordOfHead
		}
		s, ok := oneLine(out[k], most)
		if !ok || s == "" {
			return nil, fmt.Errorf("%s: one line of 1 to %d characters", k, most)
		}
		out[k] = s
	}
	return out, nil
}

// readLanguage reads the language code in dir. An error begins with the name of
// the file it is about.
func readLanguage(dir, code string) (Words, error) {
	file := code + ".yaml"
	b, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	w, err := ParseLanguage(file, b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return w, nil
}

// LoadLanguages reads every language in dir, by code; a file that is no good is
// returned as an error that begins with its name.
func LoadLanguages(dir string) ([]Language, []error) {
	ents, err := os.ReadDir(dir) // by name
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, []error{err}
	}
	var out []Language
	var errs []error
	for _, e := range ents {
		code, ok := strings.CutSuffix(e.Name(), ".yaml")
		if !ok {
			continue
		}
		w, err := readLanguage(dir, code)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, Language{code, w})
	}
	slices.SortFunc(out, func(a, b Language) int { return strings.Compare(a.Code, b.Code) }) // de before de-at
	return out, errs
}

// LanguageFile is the file of the language code in a data folder. English, which
// is built in, is written out: every word in the order of the report, to
// translate. A language that is not there is store.ErrNotFound.
func LanguageFile(dataDir, code string) ([]byte, error) {
	if code == englishCode {
		text := func(s string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s} }
		doc := yaml.Node{Kind: yaml.MappingNode}
		for _, w := range words {
			doc.Content = append(doc.Content, text(string(w.Key)), text(w.English))
		}
		return yaml.Marshal(&doc)
	}
	if !languageRe.MatchString(code) {
		return nil, store.ErrNotFound
	}
	b, err := os.ReadFile(filepath.Join(LanguagesDir(dataDir), code+".yaml"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, store.ErrNotFound
	}
	return b, err
}

// withWords is the brand b with the words of its language, from the folder
// beside its own, dir.
func (b Brand) withWords(dir string) (Brand, error) {
	if b.Language == "" {
		return b, nil
	}
	w, err := readLanguage(filepath.Join(filepath.Dir(dir), "languages"), b.Language)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Brand{}, fmt.Errorf("brand %s: language %s: .yars/languages/%s.yaml not found", b.ID, b.Language, b.Language)
	case err != nil:
		return Brand{}, fmt.Errorf("brand %s: language %s: %w", b.ID, b.Language, err)
	}
	b.Words = w
	return b, nil
}
